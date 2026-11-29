__upe_prompt() {
    if [[ -z ${__upe_prompt_active-} ]]; then
        __upe_prompt_active=1
        "$__upe_bin" prompt --tty || :
        builtin unset __upe_prompt_active
    fi
}

__upe_cleanup_traps() {
    if [[ -n ${__upe_usr1_trap-} && $(builtin trap -p USR1) == "$__upe_usr1_trap" ]]; then
        builtin trap - USR1
    fi
    if [[ -n ${__upe_urg_trap-} && $(builtin trap -p URG) == "$__upe_urg_trap" ]]; then
        builtin trap - URG
    fi
    if [[ -n ${__upe_winch_trap-} && $(builtin trap -p WINCH) == "$__upe_winch_trap" ]]; then
        builtin trap - WINCH
    fi
    if [[ -n ${__upe_exit_trap-} && $(builtin trap -p EXIT) == "$__upe_exit_trap" ]]; then
        if [[ -n ${__upe_old_exit-} ]]; then
            builtin eval "$__upe_old_exit"
        else
            builtin trap - EXIT
        fi
    fi
    builtin unset __upe_registered __upe_usr1_trap __upe_urg_trap __upe_winch_trap __upe_exit_trap __upe_old_exit __upe_user_exit
}

__upe_wake() {
    if [[ $(builtin trap -p USR1) == "${__upe_usr1_trap-}" ]]; then
        __upe_prompt
    else
        __upe_cleanup_traps
        __upe_exit 0
    fi
}

__upe_exit() {
    "$__upe_bin" _shell-tty unregister bash "$BASHPID" || :
    return "$1"
}

__upe_init() {
    [[ $- == *i* && -n ${SSH_CONNECTION-} && -z ${__upe_registered-} ]] || return 0
    if [[ -n $(builtin trap -p USR1) || -n $(builtin trap -p URG) ]]; then
        builtin printf '%s\n' 'upe: SSH terminal hook left the existing USR1 or URG handler in place' >&2
        return 0
    fi
    "$__upe_bin" _shell-tty check bash "$BASHPID" || return 0
    local IFS=$' \t\n'
    local old_exit
    old_exit=$(builtin trap -p EXIT)
    __upe_old_exit=$old_exit
    if [[ -n $old_exit ]]; then
        builtin eval "set -- ${old_exit#trap -- }"
        __upe_user_exit=$1
        # Both branches preserve the exit status for the old handler, including under errexit.
        builtin trap 'if __upe_exit "$?"; then builtin eval "${__upe_user_exit-}"; else builtin eval "${__upe_user_exit-}"; fi' EXIT
    else
        builtin trap '__upe_exit "$?"' EXIT
    fi
    __upe_exit_trap=$(builtin trap -p EXIT)
    builtin trap '__upe_prompt' USR1
    __upe_usr1_trap=$(builtin trap -p USR1)
    builtin trap '__upe_wake' URG
    __upe_urg_trap=$(builtin trap -p URG)
    # A caught WINCH wakes Readline on versions that defer URG while idle.
    if [[ -z $(builtin trap -p WINCH) ]]; then
        builtin trap ':' WINCH
        __upe_winch_trap=$(builtin trap -p WINCH)
    fi
    if "$__upe_bin" _shell-tty register bash "$BASHPID"; then
        __upe_registered=1
    else
        __upe_cleanup_traps
        return 1
    fi
}

__upe_init
