#!/bin/sh
# Debian postinst for kusabi. It only prints a hint: installing the package
# never enables a timer, notifications or the login summary.
set -e
if [ "${1:-}" = "configure" ] && [ -z "${2:-}" ]; then
	printf '%s\n' "Run 'sudo kusabi setup' to enable daily checks and notifications."
fi
exit 0
