package com.acme;
import org.springframework.web.multipart.MultipartFile;

/** Constructs that CONTAIN a guard keyword but are not guards. */
public class SubstringTraps {
    // NOT A GUARD: "Origin" is a substring of getOriginalFilename
    public String upload(MultipartFile multipartFile) {
        return multipartFile.getOriginalFilename();
    }

    // NOT A GUARD: "csrf" appears only inside a string literal naming a lesson
    public Object lessonState(SessionData userSessionData) {
        return userSessionData.getValue("csrf-get-success");
    }

    // NOT A GUARD: a test helper naming a lesson, not a control
    public void setup() { startLesson("CSRF", false); }

    // NOT A GUARD: "permitted" inside an error message
    public void deny() { throw new IllegalStateException("operation not permitted"); }

    // NOT A GUARD: a comment describing authorization
    public void work() {
        // hasRole('ADMIN') is checked upstream by the gateway
        doWork();
    }

    // NOT A GUARD: a field named after a control but never evaluated
    private boolean isAuthenticated = false;
    public void ignore() { doWork(); }
}
