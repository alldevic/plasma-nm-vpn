# SPDX-License-Identifier: MIT
# bash completion for nmvpn: its options, then the command's own completion.
_nmvpn() {
    local cur prev words cword i
    _init_completion || return
    for ((i = 1; i < cword; i++)); do
        case ${words[i]} in
            -d | --direct) ;;
            -s | --status | -h | --help | --check=*) return ;;
            -c | --check)
                ((i == cword - 1)) && _known_hosts_real -- "$cur"
                return
                ;;
            --) _command_offset $((i + 1)); return ;;
            *) _command_offset "$i"; return ;;
        esac
    done
    if [[ $cur == -* ]]; then
        if ((cword == 1)); then
            COMPREPLY=($(compgen -W '--direct --status --check --help' -- "$cur"))
        fi
    else
        _command_offset "$cword"
    fi
}
complete -F _nmvpn nmvpn
