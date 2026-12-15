package com.guardurl.controlplane.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * Loads local .env configuration safely without overriding OS environment variables.
 * Strips quotes and inline comments so comments in .env files never leak into property values.
 */
public class DotenvEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    private static final String SOURCE_NAME = "guardurlDotenv";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        if ("test".equalsIgnoreCase(environment.getProperty("guardurl.environment"))) {
            return;
        }
        Path dotenvPath = resolveDotenvPath();
        if (dotenvPath == null) {
            return;
        }
        Map<String, Object> parsed = new LinkedHashMap<>();
        try {
            List<String> lines = Files.readAllLines(dotenvPath, StandardCharsets.UTF_8);
            for (String rawLine : lines) {
                parseLine(rawLine, parsed, environment);
            }
        } catch (IOException ignore) {
            return;
        }
        if (!parsed.isEmpty()) {
            environment.getPropertySources().addLast(new MapPropertySource(SOURCE_NAME, parsed));
        }
    }

    private Path resolveDotenvPath() {
        List<Path> candidates = List.of(
                Paths.get(".env"),
                Paths.get("..", "..", ".env"),
                Paths.get("..", ".env")
        );
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private void parseLine(
            String rawLine,
            Map<String, Object> target,
            ConfigurableEnvironment environment
    ) {
        String trimmed = rawLine.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return;
        }
        if (trimmed.startsWith("export ")) {
            trimmed = trimmed.substring("export ".length()).trim();
        }
        int eqIndex = trimmed.indexOf('=');
        if (eqIndex <= 0) {
            return;
        }
        String key = trimmed.substring(0, eqIndex).trim();
        if (key.isEmpty() || environment.containsProperty(key) || System.getenv(key) != null) {
            return;
        }
        String valuePart = stripInlineComment(trimmed.substring(eqIndex + 1).trim());
        target.put(key, unquote(valuePart));
    }

    private String stripInlineComment(String rawValue) {
        if (rawValue.isEmpty()) {
            return "";
        }
        char quoteChar = '\0';
        for (int i = 0; i < rawValue.length(); i++) {
            char ch = rawValue.charAt(i);
            if ((ch == '"' || ch == '\'') && quoteChar == '\0') {
                quoteChar = ch;
            } else if (ch == quoteChar) {
                quoteChar = '\0';
            } else if (ch == '#' && quoteChar == '\0' && (i == 0 || Character.isWhitespace(rawValue.charAt(i - 1)))) {
                return rawValue.substring(0, i).trim();
            }
        }
        return rawValue.trim();
    }

    private String unquote(String value) {
        if (value.length() >= 2) {
            char first = value.charAt(0);
            char last = value.charAt(value.length() - 1);
            if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
                return value.substring(1, value.length() - 1);
            }
        }
        return value;
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
