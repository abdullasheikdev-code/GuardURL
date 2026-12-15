package com.guardurl.controlplane;

import com.guardurl.controlplane.config.ControlPlaneProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for GuardURL Control Plane (Phase 4).
 */
@SpringBootApplication
@EnableConfigurationProperties(ControlPlaneProperties.class)
public class ControlPlaneApplication {

    /**
     * Boots the Spring Boot control plane application.
     *
     * @param args CLI arguments
     */
    public static void main(String[] args) {
        SpringApplication.run(ControlPlaneApplication.class, args);
    }
}
