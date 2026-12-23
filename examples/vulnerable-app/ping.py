"""Command injection: the host name reaches a shell."""

import subprocess


def ping(host):
    return subprocess.check_output("ping -c 1 " + host, shell=True)
