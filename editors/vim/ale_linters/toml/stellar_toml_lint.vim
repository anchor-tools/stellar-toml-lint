" Vim ALE linter for stellar.toml using stellar-toml-lint.
"
" Install this file at:
"   ~/.vim/ale_linters/toml/stellar_toml_lint.vim
" or, with vim-plug:
"   Plug 'anchor-tools/stellar-toml-lint', {'rtp': 'editors/vim'}
"
" The linter invokes `stellar-toml-lint --format unix` and parses every
" diagnostic record of the form:
"   <file>:<line>:<col>: <error|warning|info> [<rule-id>]: <message>
"
" The leading `.+` in the pattern consumes Windows drive letters and spaces in
" paths while stopping at the line/column pair that follows.

call ale#Set('toml_stellar_toml_lint_executable', 'stellar-toml-lint')
call ale#Set('toml_stellar_toml_lint_use_global', get(g:, 'ale_use_global_executables', 0))

function! ale_linters#toml#stellar_toml_lint#GetExecutable(buffer) abort
    return ale#Var(a:buffer, 'toml_stellar_toml_lint_executable')
endfunction

function! ale_linters#toml#stellar_toml_lint#GetCommand(buffer) abort
    return '%e --format unix %t'
endfunction

function! ale_linters#toml#stellar_toml_lint#Handle(buffer, lines) abort
    let l:pattern = '\v^(.+):(\d+):(\d+): (error|warning|info) \[([^\]]+)\]: (.*)$'
    let l:output = []

    for l:line in a:lines
        let l:match = matchlist(l:line, l:pattern)
        if empty(l:match)
            continue
        endif

        call add(l:output, {
        \   'filename': l:match[1],
        \   'lnum': str2nr(l:match[2]),
        \   'col': str2nr(l:match[3]),
        \   'type': toupper(l:match[4][0]),
        \   'code': l:match[5],
        \   'text': l:match[6],
        \})
    endfor

    return l:output
endfunction

call ale#linter#Define('toml', {
\   'name': 'stellar_toml_lint',
\   'executable': function('ale_linters#toml#stellar_toml_lint#GetExecutable'),
\   'command': function('ale_linters#toml#stellar_toml_lint#GetCommand'),
\   'callback': 'ale_linters#toml#stellar_toml_lint#Handle',
\})
