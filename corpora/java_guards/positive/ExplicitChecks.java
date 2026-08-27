package com.acme;
import javax.servlet.http.HttpServletRequest;

public class ExplicitChecks {
    // GUARD: authz, restrict, scope=method, subject=admin
    public void adminOnly(HttpServletRequest request) {
        if (!request.isUserInRole("admin")) {
            throw new SecurityException("forbidden");
        }
        doWork();
    }

    // GUARD: ownership, restrict, scope=method, subject=ownerId
    public void updateDoc(Doc doc, User current) {
        if (!doc.getOwnerId().equals(current.getId())) {
            throw new AccessDeniedException("not owner");
        }
        doc.save();
    }

    // GUARD: allowlist, restrict, scope=method, subject=target
    private static final java.util.Set<String> ALLOWED_HOSTS =
        java.util.Set.of("a.internal", "b.internal");
    public void fetch(String target) {
        if (!ALLOWED_HOSTS.contains(target)) {
            throw new IllegalArgumentException("host not allowed");
        }
        http.get(target);
    }
}
