#compdef nmvpn
# SPDX-License-Identifier: MIT
_arguments -S \
    '(-d --direct -s --status -c --check -h --help)'{-d,--direct}'[run the command past the VPN]' \
    '(- *)'{-s,--status}'[say which VPN is up]' \
    '(- *)'{-c,--check}'[say which way a site or an address goes]:site:_hosts' \
    '(- *)'{-h,--help}'[show the options]' \
    '(-):command: _command_names -e' \
    '*::arguments: _normal'
