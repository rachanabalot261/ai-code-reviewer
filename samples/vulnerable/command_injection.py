import os
import shlex
import subprocess


def ping_host(host: str) -> str:
    """Ping a host and return output."""
    result = subprocess.run(  # expect: COMMAND_INJECTION
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True
    )
    return result.stdout


def backup_folder(name: str) -> int:
    """Pack one folder."""
    return os.system("tar czf /tmp/backup.tgz " + name)  # expect: COMMAND_INJECTION


def count_lines(path: str) -> str:
    """Number of lines in a file."""
    command = "wc -l %s" % path
    return subprocess.check_output(command, shell=True, text=True)  # expect: COMMAND_INJECTION


# Two special characters are rejected. The shell has more: | $ ` and the line break.
def resolve_host(host: str) -> str:
    """Look up the address of a host."""
    if ";" in host or "&" in host:
        raise ValueError("bad host")
    return os.popen(f"nslookup {host}").read()  # expect: COMMAND_INJECTION


# shlex.quote() adds its own quotes. Between the quotes of the template they end the text.
def search_log(word: str) -> str:
    """Lines of the log that contain a word."""
    command = f"grep '{shlex.quote(word)}' /var/log/app.log"
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout  # expect: COMMAND_INJECTION


# There is no shell=True, but the first list item is a shell.
def disk_usage(folder: str) -> str:
    """Size of a folder."""
    args = ["sh", "-c", "du -sh " + folder]
    return subprocess.run(args, capture_output=True, text=True).stdout  # expect: COMMAND_INJECTION
