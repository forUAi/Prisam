package com.acme;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

/** Guards whose coverage of a given handler cannot be decided locally. */
public class PatternScope {
    public void configure(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                // AMBIGUOUS: pattern may or may not cover a given controller route
                .requestMatchers("/api/**").hasAuthority("API"));
    }
}
