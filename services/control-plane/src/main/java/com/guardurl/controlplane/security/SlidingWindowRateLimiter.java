package com.guardurl.controlplane.security;

import com.guardurl.controlplane.config.ControlPlaneProperties;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

/**
 * Atomic Redis sliding-window rate limiter on {@code rl:{tenant}:{key_prefix}} with an automatic
 * circuit-breaker in-memory fallback when Redis is unreachable.
 */
@Service
public class SlidingWindowRateLimiter {

    private static final long WINDOW_MS = 60_000L;

    private static final String SLIDING_WINDOW_LUA = ""
            + "local key = KEYS[1]\n"
            + "local now_ms = tonumber(ARGV[1])\n"
            + "local window_ms = tonumber(ARGV[2])\n"
            + "local limit = tonumber(ARGV[3])\n"
            + "local member = ARGV[4]\n"
            + "redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)\n"
            + "local count = redis.call('ZCARD', key)\n"
            + "if count >= limit then\n"
            + "  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')\n"
            + "  local reset_ms = window_ms\n"
            + "  if #oldest >= 2 then\n"
            + "    reset_ms = math.max(1000, window_ms - (now_ms - tonumber(oldest[2])))\n"
            + "  end\n"
            + "  return {0, count, reset_ms}\n"
            + "end\n"
            + "redis.call('ZADD', key, now_ms, member)\n"
            + "redis.call('PEXPIRE', key, window_ms)\n"
            + "return {1, count + 1, window_ms}\n";

    private final StringRedisTemplate redisTemplate;
    private final DefaultRedisScript<List> redisScript;
    private final long circuitBreakerMs;
    private final AtomicLong circuitOpenUntilMs = new AtomicLong(0L);
    private final Map<String, Deque<Long>> memoryBuckets = new ConcurrentHashMap<>();

    /**
     * Creates a Redis-backed rate limiter with in-process fallback.
     *
     * @param redisTemplate Spring Redis template
     * @param properties control-plane properties
     */
    public SlidingWindowRateLimiter(
            StringRedisTemplate redisTemplate,
            ControlPlaneProperties properties
    ) {
        this.redisTemplate = redisTemplate;
        this.circuitBreakerMs = Math.max(1L, properties.getRedisCircuitBreakerSeconds()) * 1000L;
        this.redisScript = new DefaultRedisScript<>();
        this.redisScript.setScriptText(SLIDING_WINDOW_LUA);
        this.redisScript.setResultType(List.class);
    }

    /**
     * Checks and records a request against the tenant/key sliding window quota.
     *
     * @param tenantId verified tenant UUID
     * @param keyPrefix non-secret key/session prefix
     * @param limitRpm maximum allowed requests per 60s window
     * @return decision containing allowance and standard header metadata
     */
    public RateLimitDecision checkAndConsume(UUID tenantId, String keyPrefix, int limitRpm) {
        int safeLimit = Math.max(1, limitRpm);
        String key = "rl:" + tenantId + ":" + keyPrefix;
        long nowMs = System.currentTimeMillis();

        if (nowMs >= circuitOpenUntilMs.get() && redisTemplate != null) {
            try {
                String member = nowMs + ":" + UUID.randomUUID();
                List<?> rawResult = redisTemplate.execute(
                        redisScript,
                        List.of(key),
                        String.valueOf(nowMs),
                        String.valueOf(WINDOW_MS),
                        String.valueOf(safeLimit),
                        member
                );
                if (rawResult != null && rawResult.size() >= 3) {
                    long allowedFlag = toLong(rawResult.get(0));
                    long currentCount = toLong(rawResult.get(1));
                    long resetMs = Math.max(1000L, toLong(rawResult.get(2)));
                    int remaining = (int) Math.max(0L, safeLimit - currentCount);
                    int resetSeconds = (int) Math.max(1L, Math.ceilDiv(resetMs, 1000L));
                    boolean allowed = allowedFlag == 1L;
                    return new RateLimitDecision(
                            allowed,
                            safeLimit,
                            remaining,
                            resetSeconds,
                            allowed ? 0 : resetSeconds,
                            "redis"
                    );
                }
            } catch (Exception ignore) {
                circuitOpenUntilMs.set(nowMs + circuitBreakerMs);
            }
        }
        return checkMemoryFallback(key, safeLimit, nowMs);
    }

    private RateLimitDecision checkMemoryFallback(String key, int limit, long nowMs) {
        Deque<Long> timestamps = memoryBuckets.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (timestamps) {
            long cutoff = nowMs - WINDOW_MS;
            while (!timestamps.isEmpty() && timestamps.peekFirst() <= cutoff) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= limit) {
                long oldest = timestamps.peekFirst() != null ? timestamps.peekFirst() : nowMs;
                long resetMs = Math.max(1000L, WINDOW_MS - (nowMs - oldest));
                int resetSeconds = (int) Math.max(1L, Math.ceilDiv(resetMs, 1000L));
                return new RateLimitDecision(false, limit, 0, resetSeconds, resetSeconds, "memory_fallback");
            }
            timestamps.addLast(nowMs);
            int remaining = Math.max(0, limit - timestamps.size());
            return new RateLimitDecision(true, limit, remaining, 60, 0, "memory_fallback");
        }
    }

    /**
     * Reports whether Redis sliding-window mode is currently closed (healthy).
     *
     * @return true when circuit breaker is closed and Redis responds to PING
     */
    public boolean isRedisHealthy() {
        if (System.currentTimeMillis() < circuitOpenUntilMs.get() || redisTemplate == null) {
            return false;
        }
        try {
            var connectionFactory = redisTemplate.getConnectionFactory();
            if (connectionFactory == null) {
                return false;
            }
            try (var conn = connectionFactory.getConnection()) {
                return "PONG".equalsIgnoreCase(conn.ping());
            }
        } catch (Exception ignore) {
            return false;
        }
    }

    private long toLong(Object value) {
        if (value instanceof Number num) {
            return num.longValue();
        }
        return Long.parseLong(String.valueOf(value));
    }

    /**
     * Sliding-window quota evaluation result.
     *
     * @param allowed whether request is within quota
     * @param limit configured RPM quota
     * @param remaining remaining requests in current 60s window
     * @param resetSeconds seconds until oldest slot expires
     * @param retryAfterSeconds retry hint when rejected
     * @param backend storage backend serving this check (redis or memory_fallback)
     */
    public record RateLimitDecision(
            boolean allowed,
            int limit,
            int remaining,
            int resetSeconds,
            int retryAfterSeconds,
            String backend
    ) {
    }
}
