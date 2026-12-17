;;; flycheck-stellar-toml.el --- Flycheck support for stellar.toml -*- lexical-binding: t; -*-

;; Author: anchor-tools
;; Keywords: tools, languages
;; Package-Requires: ((emacs "27.1") (flycheck "32"))
;; URL: https://github.com/anchor-tools/stellar-toml-lint

;;; Commentary:
;; Run stellar-toml-lint with --format unix and parse its single-line
;; diagnostics with Flycheck. The error patterns accept POSIX paths, Windows
;; drive-letter paths, and paths containing spaces because `file-name' is
;; greedy up to the line and column numbers.

;;; Code:

(require 'flycheck)

(flycheck-define-checker stellar-toml
  "A stellar.toml syntax and SEP-1 checker using stellar-toml-lint."
  :command ("stellar-toml-lint" "--format" "unix" source)
  :error-patterns
  ((error line-start (file-name) ":" line ":" column ": error [" (id (one-or-more (not "]"))) "]: " (message) line-end)
   (warning line-start (file-name) ":" line ":" column ": warning [" (id (one-or-more (not "]"))) "]: " (message) line-end)
   (info line-start (file-name) ":" line ":" column ": info [" (id (one-or-more (not "]"))) "]: " (message) line-end))
  :modes (toml-mode conf-toml-mode))

(add-to-list 'flycheck-checkers 'stellar-toml)

(provide 'flycheck-stellar-toml)

;;; flycheck-stellar-toml.el ends here
