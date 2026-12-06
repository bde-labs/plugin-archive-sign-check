"""Run the checker: python3 -B -m plugin_archive_sign_check [--json] FILE"""
import sys

from .cli import main

sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
