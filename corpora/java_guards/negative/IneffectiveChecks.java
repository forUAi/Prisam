package com.acme;
import javax.servlet.http.HttpServletRequest;

/** Real check APIs used in ways that protect nothing. */
public class IneffectiveChecks {
    // NOT EFFECTIVE: result discarded
    public void discarded(HttpServletRequest request) {
        request.isUserInRole("admin");
        doWork();
    }

    // NOT EFFECTIVE: branch is empty; nothing is prevented
    public void emptyBranch(HttpServletRequest request) {
        if (!request.isUserInRole("admin")) {
            // TODO
        }
        doWork();
    }

    // NOT EFFECTIVE: the check only logs
    public void logsOnly(HttpServletRequest request) {
        if (!request.isUserInRole("admin")) {
            log.warn("unauthorized attempt");
        }
        doWork();
    }

    // NOT EFFECTIVE: guard is on a DIFFERENT method in the same class
    public void guardedNeighbour(HttpServletRequest request) {
        if (!request.isUserInRole("admin")) throw new SecurityException("no");
    }
    public void unguarded() { doWork(); }
}
