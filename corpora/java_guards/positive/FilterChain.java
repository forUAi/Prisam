package com.acme;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

public class FilterChain {
    public void configure(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/admin/**").hasAuthority("ADMIN") // admin area
                .anyRequest().authenticated());
    }
}
