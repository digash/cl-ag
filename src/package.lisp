;;;; -*- mode: lisp -*-

(defpackage #:cl-ag-contain
  (:use #:cl)
  (:local-nicknames (#:posix #:sb-posix))
  (:export #:main
           #:run-spec-file
           #:warm-up)
  (:documentation "Pure-SBCL Linux namespace container helper (modeled on gushelco/cl/contain.lisp):
private user/mount/PID/net/IPC/UTS/cgroup namespaces, read-only tmpfs root over a Guix store
closure, locked nested user+mount namespace, and PID 1 signal forwarding."))

(defpackage #:cl-ag-fs
  (:use #:cl)
  (:local-nicknames (#:posix #:sb-posix)
                    (#:re #:cl-ppcre)
                    (#:lp #:lparallel)
                    (#:b64 #:cl-base64)
                    (#:json #:com.inuoe.jzon)
                    (#:diff #:diff))
  (:export #:fs-error
           #:subprocess-forbidden
           #:protected-path-error
           #:read-only-mode-error
           #:network-forbidden-error
           #:eval-interrupted
           #:*read-only-p*
           #:*default-policy-json*
           #:load-policy
           #:check-path
           #:check-writable
           #:protected-path-p
           #:loopback-host-p
           #:internal-host-p
           #:resolve-path
           #:realpath-resolve
           #:cwd
           #:cd
           #:env
           #:setenv
           #:stat
           #:ls
           #:find-files
           #:grep
           #:read-file
           #:read-image
           #:write-file
           #:edit-file
           #:edit-file*
           #:diff-strings
           #:diff-files
           #:mkdir
           #:cp
           #:mv
           #:rm
           #:ps
           #:meminfo
           #:mounts
           #:uname)
  (:documentation "Pure-SBCL helpers for file I/O, editing, POSIX filesystem
traversal, parallel regex search, Linux /proc introspection, and runtime safety guards."))

(defpackage #:cl-ag-worker
  (:use #:cl #:cl-ag-fs)
  (:local-nicknames (#:posix #:sb-posix)
                    (#:sockets #:sb-bsd-sockets)
                    (#:json #:com.inuoe.jzon)
                    (#:bt #:bordeaux-threads)
                    (#:dissect #:dissect)
                    (#:gray #:trivial-gray-streams))
  (:export #:main
           #:run-self-test
           #:install-runtime-guards)
  (:documentation "Persistent isolated NDJSON SBCL evaluator worker with zero-subprocess lockdown."))

(defpackage #:cl-ag-user
  (:use #:cl #:cl-ag-fs #:arrow-macros)
  (:import-from #:access #:access #:accesses)
  (:import-from #:metabang.bind #:bind)
  (:import-from #:trivial-do #:dohash #:doalist #:dolist*)
  (:local-nicknames (#:posix #:sb-posix)
                    (#:fs #:uiop)
                    (#:pu #:pathname-utils)
                    (#:attr #:org.shirakumo.file-attributes)
                    (#:notify #:org.shirakumo.file-notify)
                    (#:re #:cl-ppcre)
                    (#:str #:str)
                    (#:a #:alexandria)
                    (#:s #:serapeum)
                    (#:fset #:fset)
                    (#:lp #:lparallel)
                    (#:mmap #:mmap)
                    (#:json #:com.inuoe.jzon)
                    (#:jp #:cl-json-pointer/synonyms)
                    (#:yaml #:cl-yaml)
                    (#:csv #:cl-csv)
                    (#:dt #:data-table)
                    (#:xml #:plump)
                    (#:css #:clss)
                    (#:lq #:lquery)
                    (#:diff #:diff)
                    (#:b64 #:cl-base64)
                    (#:crypto #:ironclad)
                    (#:chipz #:chipz)
                    (#:salza #:salza2)
                    (#:tar #:archive)
                    (#:zip #:zip)
                    (#:sql #:sqlite)
                    (#:sxql #:sxql)
                    (#:time #:local-time)
                    (#:periods #:periods)
                    (#:num #:org.mapcar.parse-number)
                    (#:uri #:quri)
                    (#:png #:pngload)
                    (#:match #:trivia)
                    (#:repl #:repl-utilities)
                    (#:bt #:bordeaux-threads)
                    (#:dissect #:dissect))
  (:documentation "Default interactive evaluation package for cl-ag's isolated
SBCL worker, exposing :cl-ag-fs helpers, arrow macros, access/bind/trivial-do,
and short package-local nicknames for all preloaded Guix Common Lisp libraries."))

(defpackage #:cl-ag
  (:use #:cl)
  (:local-nicknames (#:fs #:cl-ag-fs)
                    (#:posix #:sb-posix)
                    (#:re #:cl-ppcre)
                    (#:json #:com.inuoe.jzon)
                    (#:crypto #:ironclad)
                    (#:bt #:bordeaux-threads)
                    (#:dissect #:dissect)
                    (#:uri #:quri))
  (:export #:cl-ag-error
           #:agent-aborted
           #:budget-exceeded
           #:policy-denied
           #:*http-request-fn*
           #:*command-executor-fn*
           #:*command-output-fn*
           #:*audit-log-fn*
           #:*active-hooks*
           #:*tool-scope*
           #:*llm-backend*
           #:*approver*
           #:*permission-mode*
           #:*mcp-manager*
           #:*worker-client*
           #:*session-cwd*
           #:*cancel-flag*
           #:*default-model*
           #:*default-reasoning-effort*
           #:*gateway-name*
           #:*gateway-key-variable*
           #:*gateway-base-url*
           #:json-object
           #:http-post-json
           #:read-sse-events
           #:request-digest
           #:fixed-deny-reason
           #:set-permission-mode
           #:record-user-request
           #:recent-user-requests
           #:base-approver
           #:mock-approver
           #:evaluate-approval
           #:host-exit
           #:base-llm
           #:responses-llm
           #:mock-llm
           #:llm-complete
           #:llm-response
           #:make-llm-response
           #:llm-response-text
           #:llm-response-reasoning
           #:llm-response-tool-calls
           #:llm-response-input-tokens
           #:llm-response-output-tokens
           #:llm-response-cost-usd
           #:hook
           #:hook-event
           #:hook-effect
           #:on-event
           #:recursion-limit
           #:return-type-hook
           #:trajectory-recorder
           #:context-window-warning
           #:with-agent-scope
           #:mcp-manager
           #:load-mcp-config
           #:mcp-search-tools
           #:mcp-call-tool
           #:worker-client
           #:worker-eval
           #:worker-close
           #:tool-spec
           #:default-tools
           #:tool-schemas
           #:execute-tool
           #:agent-session
           #:make-session
           #:session-save
           #:session-load
           #:session-fork
           #:session-delete
           #:list-saved-sessions
           #:compact-session
           #:load-available-skills
           #:invoke
           #:run-acp-server
           #:run-self-test
           #:main)
  (:documentation "Pure Common Lisp coding agent with Jaz-inspired hooks,
scopes and recursion limits; structured :cl-ag-fs file tools; isolated SBCL worker;
an argv-only host exit judged by the site approver in auto mode; pure-CL MCP
clients; and a native ACP server for Emacs agent-shell."))
