package com.guardurl.controlplane.config;

import com.guardurl.controlplane.security.ZeroTrustAuthFilter;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Stateless security configuration wiring zero-trust credential checks, explicit CORS origins,
 * and hardened HTTP security response headers.
 */
@Configuration
public class SecurityConfig {

    private final ControlPlaneProperties properties;
    private final ZeroTrustAuthFilter zeroTrustAuthFilter;

    /**
     * Constructs HTTP security configuration.
     *
     * @param properties control-plane settings
     * @param zeroTrustAuthFilter zero-trust token/API-key filter
     */
    public SecurityConfig(ControlPlaneProperties properties, ZeroTrustAuthFilter zeroTrustAuthFilter) {
        this.properties = properties;
        this.zeroTrustAuthFilter = zeroTrustAuthFilter;
    }

    /**
     * Defines stateless security filter chain with scope-agnostic gate and fine-grained
     * RBAC checks enforced in services/controllers.
     *
     * @param http Spring HTTP security builder
     * @return configured filter chain
     * @throws Exception if configuration fails
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .headers(headers -> headers
                        .contentTypeOptions(opt -> { })
                        .frameOptions(frame -> frame.deny())
                        .referrerPolicy(ref -> ref.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER
                        ))
                )
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        .requestMatchers(
                                "/health",
                                "/actuator/health",
                                "/actuator/health/**",
                                "/actuator/prometheus",
                                "/api/v1/auth/login",
                                "/api/v1/auth/register",
                                "/api/v1/auth/providers",
                                "/api/v1/auth/oauth2/exchange",
                                "/api/v1/auth/oauth2/authorize/**",
                                "/api/v1/auth/oauth2/callback/**",
                                "/api/v1/auth/oauth2/complete",
                                "/api/v1/auth/demo",
                                "/api/v1/auth/session"
                        ).permitAll()
                        .anyRequest().authenticated()
                )
                .addFilterBefore(zeroTrustAuthFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * Restricts browser CORS access strictly to configured dashboard origins.
     *
     * @return CORS source bean
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(properties.getCorsOriginList());
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of(
                "Authorization",
                "Content-Type",
                "X-API-Key",
                "X-Request-Id"
        ));
        config.setExposedHeaders(List.of(
                "X-Request-Id",
                "X-RateLimit-Limit",
                "X-RateLimit-Remaining",
                "X-RateLimit-Reset",
                "X-RateLimit-Backend",
                "X-Control-Plane-Ms",
                "Retry-After"
        ));
        config.setAllowCredentials(false);
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
