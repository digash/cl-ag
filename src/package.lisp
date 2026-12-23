;;;; -*- mode: lisp -*-

(defpackage #:cl-ag-fs
  (:use #:cl)
  (:local-nicknames (#:posix #:sb-posix)
                    (#:re #:cl-ppcre)
                    (#:lp #:lparallel)
                    (#:b64 #:cl-base64)
                    (#:json #:com.inuoe.jzon)
                    (#:diff #:diff))
  (:export #:fs-error
           #:protected-path-error
           #:eval-interrupted
           #:*default-policy-json*
           #:load-policy
           #:stop-lparallel-kernel
           #:check-path
           #:protected-path-p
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
traversal, parallel regex search, Linux /proc introspection, and protected-path checks."))

(defpackage #:cl-ag-worker
  (:use #:cl #:cl-ag-fs)
  (:local-nicknames (#:posix #:sb-posix)
                    (#:json #:com.inuoe.jzon)
                    (#:bt #:bordeaux-threads)
                    (#:dissect #:dissect)
                    (#:gray #:trivial-gray-streams))
  (:export #:main
           #:run-self-test
           #:*source-directory*
           #:*session-id*
           #:*contexts*
           #:context
           #:host-exit
           #:mcp-call-tool
           #:dump-image)
  (:documentation "Persistent NDJSON SBCL evaluator worker, sandboxed by its Guix container's mounts and namespaces."))

(defpackage #:cl-ag-kb
  (:nicknames #:kb)
  (:use #:cl)
  (:local-nicknames (#:fs #:cl-ag-fs)
                    (#:posix #:sb-posix)
                    (#:re #:cl-ppcre)
                    (#:json #:com.inuoe.jzon)
                    (#:crypto #:ironclad)
                    (#:bt #:bordeaux-threads))
  (:export #:service
           #:open-service
           #:close-service
           #:backup
           #:restore
           #:make-client-context
           #:item-visible-p
           #:observe
           #:retract
           #:lookup
           #:explain
           #:changes
           #:propose
           #:claim
           #:report
           #:status
           #:handle-request
           #:handle-json-request
           #:start-socket-server
           #:socket-call
           #:open-offline-queue
           #:client-request
           #:flush-offline-queue
           #:expire-history-before
           #:service-domain
           #:service-store-dir
           #:service-lock
           #:service-vg-graph
           #:service-seq
           #:service-min-seq
           #:service-events
           #:service-claims
           #:service-claim-order
           #:service-dedup
           #:service-proposals
           #:service-disputes
           #:service-attempts
           #:service-work-owners
           #:service-pending-digests
           #:service-run-budgets
           #:service-plans
           #:service-server-thread
           #:service-closed-p
           #:service-domain-of
           #:user-kb-store-dir
           #:user-kb-socket-path
           #:make-peer-origin-id
           #:register-peer
           #:start-peer-replication
           #:stop-peer-replication
           #:sync-with-hub
           #:refresh-from-vg
           #:migrate-legacy-state-sexp
           #:queue-stale-p
           #:queue-pending)
  (:documentation "Durable Knowledge Base service speaking pure S-expressions internally and over its private Unix socket, with a thin JSON adapter only at external boundaries."))

(defpackage #:cl-ag-user
  (:use #:cl #:cl-ag-fs #:arrow-macros)
  (:import-from #:access #:access #:accesses)
  (:import-from #:metabang.bind #:bind)
  (:import-from #:trivial-do #:dohash #:doalist #:dolist*)
  (:import-from #:cl-ag-worker #:*session-id* #:*contexts* #:context #:host-exit #:mcp-call-tool
                #:dump-image)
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
                    (#:dissect #:dissect)
                    (#:kb #:cl-ag-kb))
  (:documentation "Default interactive evaluation package for cl-ag's isolated
SBCL worker, exposing :cl-ag-fs helpers, the session contexts, the forwarded host exit
and MCP call, arrow macros, access/bind/trivial-do,
and short package-local nicknames for all preloaded Guix Common Lisp libraries."))

(defpackage #:cl-ag
  (:use #:cl)
  (:local-nicknames (#:fs #:cl-ag-fs)
                    (#:kb #:cl-ag-kb)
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
           #:worker-dump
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
           #:start-controller
           #:run-relay
           #:kill-controller
           #:run-self-test
           #:main
           ;; S-expression data wire codec (CL / Scheme / Elisp)
           #:parse-bounded-sexp
           #:write-sexp
           #:sexp->string
           #:canonical-sexp-string
           #:canonical-sexp-digest
           ;; Knowledge contract (Ticket C)
           #:contract-error
           #:parse-bounded-json
           #:canonical-json-string
           #:canonical-payload-digest
           #:expand-term
           #:compact-term
           #:make-entity-ref
           #:make-typed-literal
           #:entity-ref-p
           #:typed-literal-p
           #:make-repo-entity-id
           #:normalize-claim-key
           #:make-dispute-witness
           #:detect-outcome-dispute
           #:validate-plan
           #:plan->json-object
           #:validate-plan-revision
           #:validate-observation
           #:observation->json-object
           #:validate-rule-fixture
           #:rule-fixture->json-object
           ;; Role resolution & bounded budgets (Ticket B)
           #:role-resolution-error
           #:*operator-role-map*
           #:*budget-clock-fn*
           #:*active-attempt-budget*
           #:resolve-role
           #:make-role-backend
           #:make-shared-run-budget
           #:make-attempt-budget-for-run
           #:decide-budget-action
           #:reserve-budget
           #:reconcile-budget
           #:budget-remaining-seconds
           #:summarize-catalog-prices
           ;; Shared KB service & durable evidence (Ticket E)
           #:open-kb-service
           #:close-kb-service
           #:kb-backup
           #:kb-restore
           #:make-client-context
           #:kb-handle-request
           #:start-kb-socket-server
           #:kb-socket-call
           #:open-kb-offline-queue
           #:kb-client-request
           #:kb-flush-offline-queue
           ;; Rule admission & belief revision (Ticket H)
           #:make-rule-engine
           #:register-integrity-constraint
           #:check-integrity-constraints
           #:propose-and-admit-rule
           #:revise-kb-beliefs
           #:retire-kb-rule
           #:propose-candidate-axiom
           ;; Cross-work adapters & selective context (Ticket I)
           #:read-git-revision
           #:import-code-graph-json
           #:import-consumer-pin
           #:parse-org-text
           #:import-org-directory
           #:import-org-git-repo
           #:preview-org-publication
           #:kb-wiki-ingest
           #:kb-wiki-query
           #:kb-wiki-lint
           #:kb-wiki-capture
           #:kb-knowledge-put
           #:kb-knowledge-entries
           #:kb-knowledge-search
           #:kb-knowledge-all-scopes
           #:kb-render-always-instructions
           #:kb-load-skills
           #:kb-render-index-entries
           #:export-knowledge-markdown
           #:import-memory-file-into-kb
           #:import-markdown-doc-into-kb
           #:retract-legacy-instruction-stubs
           #:migrate-all-knowledge-files
           #:build-context-packet
           #:context-delta-since
           #:session-kb-context-snippet
           #:kb-context-delta-hook
           ;; Independent jobs, isolation, escalation & discovery (Tickets F, G, J)
           #:*controller-kb*
           #:*controller-job-manager*
           #:*read-only-tool-names*
           #:*writer-tool-names*
           #:make-local-file-tool-specs
           #:make-agent-tool-specs
           #:make-kb-tool-specs
           #:open-job-manager
           #:start-agent-job
           #:get-job-status
           #:list-jobs
           #:cancel-job
           #:reconcile-job
           #:wait-for-job
           #:build-escalation-packet
           #:discover-candidate-work
           #:run-bounded-discovery-step)
  (:documentation "Pure Common Lisp coding agent with Jaz-inspired hooks,
scopes and recursion limits; structured :cl-ag-fs file tools; isolated SBCL worker;
an argv-only host exit judged by the site approver in auto mode; pure-CL MCP
clients; and a native ACP server for Emacs agent-shell."))
