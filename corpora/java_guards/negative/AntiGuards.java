package com.acme;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.access.prepost.PreAuthorize;
import javax.annotation.security.PermitAll;

/** Constructs that look like controls but REMOVE protection. */
public class AntiGuards {
    public void configure(HttpSecurity http) throws Exception {
        http
            // ANTI-GUARD: csrf protection explicitly disabled
            .csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(authorize -> authorize
                // ANTI-GUARD: grants everyone
                .requestMatchers("/admin/**").permitAll()
                .anyRequest().permitAll());
    }

    // ANTI-GUARD: annotation present, but permits everyone
    @PreAuthorize("permitAll()")
    public void openEndpoint() {}

    // ANTI-GUARD: JSR PermitAll
    @PermitAll
    public void alsoOpen() {}
}
