from flask import Flask, request, jsonify
import re

app = Flask(__name__)

SHA40 = re.compile(r"^[0-9a-f]{40}$")


@app.route("/release-gate", methods=["POST"])
def release_gate():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "decision": "block",
            "violations": ["EXCESS_PERMISSION"]
        }), 200

    violations = []

    workflow = data.get("workflow", {})
    image = data.get("image", {})

    # ---------------------------------------------------------
    # 1. EXACT LEAST-PRIVILEGE PERMISSIONS
    # ---------------------------------------------------------
    expected_permissions = {
        "contents": "read",
        "packages": "write",
        "id-token": "none"
    }

    permissions = workflow.get("permissions", {})

    if permissions != expected_permissions:
        violations.append("EXCESS_PERMISSION")

    # ---------------------------------------------------------
    # 2. PULL REQUEST MUST USE pull_request
    # ---------------------------------------------------------
    event = data.get("event")
    trigger = workflow.get("trigger")

    if event == "pull_request" and trigger != "pull_request":
        violations.append("UNSAFE_PR_TRIGGER")

    # ---------------------------------------------------------
    # 3. TESTS, MATRIX AND failFast
    # ---------------------------------------------------------
    if workflow.get("testsPassed") is not True:
        violations.append("TESTS_INCOMPLETE")

    if workflow.get("matrixComplete") is not True:
        if "TESTS_INCOMPLETE" not in violations:
            violations.append("TESTS_INCOMPLETE")

    if workflow.get("failFast") is not False:
        if "TESTS_INCOMPLETE" not in violations:
            violations.append("TESTS_INCOMPLETE")

    # ---------------------------------------------------------
    # 4. ACTION PINNING
    # ---------------------------------------------------------
    actions = workflow.get("actions", [])

    for action in actions:
        owner = action.get("owner")
        ref = action.get("ref")

        # Actions owned by GitHub's "actions" organization
        # may use version tags such as v4.
        if owner == "actions":
            continue

        # Every third-party action must use a full lowercase
        # 40-character hexadecimal SHA.
        if not isinstance(ref, str) or not SHA40.fullmatch(ref):
            violations.append("MUTABLE_ACTION")
            break

    # ---------------------------------------------------------
    # 5. MULTI-STAGE IMAGE
    # ---------------------------------------------------------
    if image.get("multiStage") is not True:
        violations.append("SINGLE_STAGE_IMAGE")

    # ---------------------------------------------------------
    # 6. NON-ROOT CONTAINER
    # ---------------------------------------------------------
    if image.get("runsAsRoot") is not False:
        violations.append("ROOT_RUNTIME")

    # ---------------------------------------------------------
    # 7. SECRET HANDLING
    # ---------------------------------------------------------
    secret_mode = image.get("secretMode")

    if secret_mode not in ("none", "buildkit"):
        violations.append("SECRET_IN_LAYER")

    # ---------------------------------------------------------
    # 8. CRITICAL VULNERABILITIES
    # ---------------------------------------------------------
    if image.get("criticalVulnerabilities") != 0:
        violations.append("CRITICAL_CVE")

    # ---------------------------------------------------------
    # 9. IMAGE MUST BE DIGEST PINNED
    # ---------------------------------------------------------
    if image.get("digestPinned") is not True:
        violations.append("UNPINNED_IMAGE")

    # ---------------------------------------------------------
    # 10. PRODUCTION REQUIREMENTS
    # ---------------------------------------------------------
    if data.get("target") == "production":

        if event != "push" or data.get("ref") != "refs/heads/main":
            violations.append("INVALID_PRODUCTION_REF")

        if workflow.get("environmentApproval") is not True:
            violations.append("APPROVAL_REQUIRED")

    # Remove duplicates while preserving order.
    violations = list(dict.fromkeys(violations))

    decision = "promote" if len(violations) == 0 else "block"

    return jsonify({
        "decision": decision,
        "violations": violations
    })


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)