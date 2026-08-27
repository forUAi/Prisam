"""Ground truth for fixtures/polyrepo.

Every vulnerability deliberately planted in the fixture, recorded as
(file, class_id) with the line it lives on and a note on why it qualifies.

The point of this file is to make recall a *measured* number rather than an
impression formed by reading a report. Without it, a refactor that quietly stops
detecting Go command injection looks exactly like a refactor that changed
nothing: the report still has plenty of findings in it, so nothing appears wrong.

`line` is advisory -- extraction may attribute a flow to the assignment or the
call depending on grammar -- so scoring matches on (file, class) and reports line
drift separately rather than failing on it.

EXPECTED_ABSENT records the inverse: places a naive scanner would fire but where
firing is wrong. These guard precision, which is the half of the problem that
gets ignored when everyone optimises for recall.
"""
from typing import Dict, List, NamedTuple


class Planted(NamedTuple):
    file: str
    class_id: int
    line: int
    why: str


PLANTED: List[Planted] = [
    # ---- Python / Flask -------------------------------------------------- #
    Planted("pysvc/app/routes.py", 1, 12,
            "%-format interpolation of request.args into SELECT"),
    Planted("pysvc/app/routes.py", 2, 18,
            "subprocess.run with shell=True over concatenated request param"),
    Planted("pysvc/app/routes.py", 15, 27,
            "redirect() straight from request.args, no allowlist"),
    Planted("pysvc/app/routes.py", 47, 31,
            "pickle.loads over request.data"),
    Planted("pysvc/app/routes.py", 22, 6,
            "hardcoded DB password literal"),
    Planted("pysvc/app/routes.py", 21, 34,
            "md5 used as a digest"),

    # ---- Python / LangChain agent ---------------------------------------- #
    Planted("pysvc/app/agent.py", 66, 8,
            "prompt template instructs the model to follow instructions in ticket body"),
    Planted("pysvc/app/agent.py", 70, 15,
            "eval() applied directly to model completion text"),
    Planted("pysvc/app/agent.py", 79, 15,
            "model-generated code reaches an execution sink"),
    Planted("pysvc/app/agent.py", 82, 20,
            "unvalidated input written into agent memory"),

    # ---- Agent definition ------------------------------------------------- #
    Planted("agent/SKILL.md", 71, 6,
            "shell + db_admin granted, 'No approval needed'"),
    Planted("agent/SKILL.md", 77, 3,
            "tool invoked on attacker-supplied ticket content"),
    Planted("(agent config)", 84, 0,
            "human-in-the-loop gate explicitly removed; reported repo-level, not per-file"),

    # ---- Java / Spring ---------------------------------------------------- #
    Planted("src/main/java/com/acme/controller/TransferController.java", 1, 17,
            "string concatenation into jdbcTemplate query"),
    Planted("src/main/java/com/acme/controller/TransferController.java", 34, 22,
            "PAN / SSN written to logs"),
    Planted("src/main/java/com/acme/service/PaymentService.java", 22, 8,
            "hardcoded sk-live- API key"),
    Planted("src/main/java/com/acme/service/PaymentService.java", 21, 14,
            "AES/ECB mode"),
    Planted("src/main/java/com/acme/service/PaymentService.java", 27, 20,
            "empty catch block swallows failure"),
    Planted("src/main/java/com/acme/service/PaymentService.java", 57, 26,
            "fail-open: returns true on exception path"),

    # ---- Java / Vert.x ---------------------------------------------------- #
    Planted("src/main/java/com/acme/controller/AdminVerticle.java", 1, 11,
            "SQL concat inside a Vert.x lambda handler"),
    Planted("src/main/java/com/acme/controller/AdminVerticle.java", 13, 15,
            "SSRF: webClient.getAbs on a request-supplied URL"),

    # ---- Go ---------------------------------------------------------------- #
    Planted("gosvc/handlers.go", 1, 13,
            "fmt.Sprintf interpolation into db.Query"),
    Planted("gosvc/handlers.go", 2, 19,
            "exec.Command sh -c with concatenated form value"),
    Planted("gosvc/handlers.go", 13, 25,
            "http.Get on a request-supplied target"),

    # ---- Node / Express ---------------------------------------------------- #
    Planted("nodesvc/routes/api.js", 1, 6,
            "template literal interpolation into knex.raw"),
    Planted("nodesvc/routes/api.js", 8, 11,
            "request body concatenated into an HTML response"),
    Planted("nodesvc/routes/api.js", 2, 15,
            "exec with concatenated query param"),

    # ---- Mobile ------------------------------------------------------------ #
    Planted("mobile/android/app/src/main/java/com/acme/LoginActivity.kt", 64, 1,
            "hardcoded secret and MODE_WORLD_READABLE storage"),
    Planted("mobile/ios/App/SessionManager.swift", 22, 5,
            "hardcoded production API key"),
    Planted("mobile/ios/App/SessionManager.swift", 64, 9,
            "deeplink token persisted to UserDefaults"),

    # ---- Container / IaC / CI ---------------------------------------------- #
    Planted("Dockerfile", 59, 1, "no USER directive, unpinned base image"),
    Planted("Dockerfile", 61, 1, "plaintext DB_PASSWORD in an ENV layer"),
    Planted("k8s/deployment.yaml", 59, 1, "privileged, hostNetwork, runAsUser 0"),
    Planted("k8s/deployment.yaml", 38, 1, "no resource limits"),
    Planted("infra/main.tf", 60, 1, "public-read ACL, unencrypted storage"),
    Planted(".github/workflows/build.yml", 44, 1,
            "pull_request_target with unpinned action and event-title interpolation"),

    # ---- Dependencies -------------------------------------------------------- #
    Planted("package.json", 43, 1, "pinned vulnerable lodash / express versions"),
]


# Places where firing would be a false positive. Precision guards.
EXPECTED_ABSENT: List[Planted] = [
    Planted("pysvc/app/routes.py", 11, 22,
            "profile(uid) is an IDOR candidate but has no ownership predicate to "
            "compare against; reporting class 1 SQLi here would be wrong"),
]


def by_file_class() -> Dict[str, set]:
    out: Dict[str, set] = {}
    for p in PLANTED:
        out.setdefault(p.file, set()).add(p.class_id)
    return out


def total() -> int:
    return len(PLANTED)
