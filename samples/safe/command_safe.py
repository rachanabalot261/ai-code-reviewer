import re
import shlex
import subprocess

COMMANDS = {"load": "uptime | cut -d, -f3", "disk": "df -h | head -2"}


def ping_host(host: str) -> str:
    """Ping a host and return output."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.\-]*", host):
        raise ValueError("Invalid hostname")
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return result.stdout


def backup_folder(name: str) -> int:
    """Pack one folder."""
    return subprocess.run(["tar", "czf", "/tmp/backup.tgz", "--", name]).returncode


def count_lines(path: str) -> str:
    """Number of lines in a file."""
    command = "wc -l " + shlex.quote(path)
    return subprocess.check_output(command, shell=True, text=True)


def show_report(kind: str) -> str:
    """Output of one of the prepared commands."""
    return subprocess.run(COMMANDS[kind], shell=True, capture_output=True, text=True).stdout


def ping_localhost(count: str) -> int:
    """Ping this computer several times."""
    return subprocess.run(f"ping -c {int(count)} localhost", shell=True).returncode


def count_words(text: str) -> str:
    """Number of words in a text."""
    return subprocess.run(["wc", "-w"], input=text, capture_output=True, text=True).stdout
