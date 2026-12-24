;;;; -*- mode: lisp -*-

(asdf:defsystem #:cl-ag
  :version "0.2.0"
  :description "Common Lisp coding agent with isolated SBCL worker, Jaz-style hooks, host exit, MCP client, and native ACP server."
  :author "Dimitry Gashinsky"
  :license "BSD-3-Clause"
  :serial t
  :depends-on (#:dexador
               #:flexi-streams
               #:sb-posix
               #:sb-bsd-sockets
               #:uiop
               #:pathname-utils
               #:access
               #:alexandria
               #:serapeum
               #:arrow-macros
               #:cl-ppcre
               #:cl-ppcre-unicode
               #:str
               #:lparallel
               #:mmap
               #:com.inuoe.jzon
               #:cl-json-pointer/synonyms
               #:cl-yaml
               #:cl-csv
               #:data-table
               #:cl-csv-data-table
               #:plump
               #:clss
               #:lquery
               #:diff
               #:cl-base64
               #:ironclad
               #:chipz
               #:salza2
               #:archive
               #:zip
               #:sqlite
               #:sxql
               #:local-time
               #:periods
               #:parse-number
               #:quri
               #:pngload
               #:fset
               #:file-attributes
               #:file-notify
               #:trivia
               #:metabang-bind
               #:trivial-do
               #:repl-utilities
               #:bordeaux-threads
               #:dissect
               #:trivial-gray-streams
               #:slynk
               #:slynk/arglists
               #:slynk/fancy-inspector
               #:slynk/package-fu
               #:slynk/mrepl
               #:slynk/trace-dialog
               #:slynk/stickers
               #:slynk/indentation
               #:graph-db/replication
               #:graph-db/rules)
  :pathname "src"
  :components ((:file "package")
               (:file "fs")
               (:file "worker")
               (:file "http")
               (:file "policy")
               (:file "approver")
               (:file "command")
               (:file "llm")
               (:file "hooks")
               (:file "mcp")
               (:file "oauth")
               (:file "worker-client")
               (:file "tools")
               (:file "kernel")
               (:file "sexp-wire")
               (:file "knowledge-contract")
               (:file "roles")
               (:file "kb")
               (:file "kb-rules")
               (:file "kb-code")
               (:file "kb-org")
               (:file "kb-knowledge")
               (:file "kb-context")
               (:file "agents")
               (:file "acp")
               (:file "main")))
