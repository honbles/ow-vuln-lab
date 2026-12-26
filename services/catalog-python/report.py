import subprocess
from flask import request

def export_report():
    name = request.args.get("name", "daily")
    return subprocess.run("tar czf /tmp/" + name + ".tgz /var/reports", shell=True).returncode
