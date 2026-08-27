package com.acme;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class AnnotationAuthz {
    // GUARD: authz, restrict, scope=method, subject=ROLE_ADMIN
    @PreAuthorize("hasRole('ROLE_ADMIN')")
    @GetMapping("/admin/users")
    public String listUsers(@RequestParam String q) {
        return repo.find(q);
    }

    // GUARD: authz, restrict, scope=method, subject=WEBGOAT_ADMIN
    @PreAuthorize("hasAuthority('WEBGOAT_ADMIN')")
    @PostMapping("/admin/reset")
    public void reset() {}
}
