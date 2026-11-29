__upe_wake() {
    __upe_pending=1
    if zle; then
        __upe_prompt
    fi
    return 0
}

__upe_prompt() {
    # With TRAPS_ASYNC, wait for the next prompt instead of starting a new
    # foreground process while an existing job owns the terminal.
    [[ -n ${__upe_pending-} && -z ${__upe_prompt_active-} ]] || return 0
    unset __upe_pending
    __upe_prompt_active=1
    if zle; then
        zle -I
        "$__upe_bin" prompt --tty || :
        zle reset-prompt
    else
        "$__upe_bin" prompt --tty || :
    fi
    unset __upe_prompt_active
}

__upe_exit() {
    "$__upe_bin" _shell-tty unregister zsh "$$" || :
}

__upe_init() {
    [[ $- == *i* && -n ${SSH_CONNECTION-} && -z ${__upe_registered-} ]] || return 0
    "$__upe_bin" _shell-tty check zsh "$$" || return 0
    autoload -Uz add-zsh-hook
    add-zsh-hook zshexit __upe_exit
    add-zsh-hook precmd __upe_prompt
    builtin trap '__upe_wake' USR1
    if "$__upe_bin" _shell-tty register zsh "$$"; then
        __upe_registered=1
    else
        add-zsh-hook -d zshexit __upe_exit
        add-zsh-hook -d precmd __upe_prompt
        builtin trap - USR1
        return 1
    fi
}

__upe_init
