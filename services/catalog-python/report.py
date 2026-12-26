import re
import subprocess
from flask import abort, request

_SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def export_report():
    name = request.args.get("name", "daily")
    if not _SAFE_NAME.fullmatch(name):
        abort(400, description="invalid report name")
    return subprocess.run(
        ["tar", "czf", "/tmp/" + name + ".tgz", "/var/reports"],
        shell=False,
    ).returncode
