;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *read-only-mode* nil
  "When true, plan mode is active and mutating external commands are blocked.")

(defparameter *protected-command-scanners*
  (list (re:create-scanner "(^|[\\s\"'=:/~])(\\.ssh|\\.gnupg|\\.aws|\\.password-store)(/|\"|\\s|$)")
        (re:create-scanner "(^|[\\s\"'/])\\.env(\\.[\\w-]+)?([\"'\\s]|$)")
        (re:create-scanner "(^|[\\s\"'=:])/proc/[^/\\s]+/(environ|mem|maps|pagemap|fd(/|\"|\\s|$))"))
  "Scanners matching credential stores, secret files, and sensitive /proc entries inside command arguments.")

(defparameter *paste-service-scanner*
  (re:create-scanner "\\b(pastebin|transfer\\.sh|0x0\\.st|termbin)\\b" :case-insensitive-mode t)
  "Scanner matching public paste services forbidden by Data Handling policy.")

(defparameter *url-scanner*
  (re:create-scanner "https?://(?:[^/\\\\\\s\"'`]*@)?(\\[[^\\]\\s]+\\]|[^/\\\\\\s:\"'`]+)"
                     :case-insensitive-mode t)
  "Scanner extracting hostnames from HTTP and HTTPS URLs in command arguments.")

(defparameter *network-copy-programs*
  '("scp" "sftp" "rsync" "rclone" "ftp" "nc" "ncat" "socat")
  "Programs that transfer files or raw data over the network.")

(defparameter *privileged-programs*
  '("sudo" "su" "doas" "update-host" "update-system")
  "Programs that modify root or host system state and always require human confirmation.")

(defparameter *subcommand-programs*
  '("guix" "graphify" "systemctl" "podman" "docker" "kubectl" "gh")
  "Multi-subcommand CLIs whose session approval keys include the subcommand.")

(defparameter *privilege-wrappers*
  '("sudo" "doas")
  "Privilege wrappers whose session approval keys include the wrapped program.")

(defparameter *read-only-git-subcommands*
  '("status" "diff" "log" "show" "rev-parse" "ls-files" "ls-tree"
    "cat-file" "describe" "shortlog" "blame" "grep" "rev-list" "merge-base"
    "fetch" "check-ignore" "check-attr" "var" "version" "help")
  "Git subcommands that inspect repository state without modifying history or working files.")

(defparameter *safe-guix-subcommands*
  '("describe" "show" "search" "weather" "size" "graph" "hash" "build" "style")
  "Guix subcommands safe for automatic local execution during development.")

(defparameter *read-only-graphify-subcommands*
  '("query" "path" "explain")
  "Graphify subcommands that query the local knowledge graph without modifying files.")

(defparameter *http-data-flags*
  '("-d" "--data" "--data-raw" "--data-binary" "--data-urlencode" "--data-ascii"
    "--json" "-F" "--form" "--form-string" "-T" "--upload-file" "--post-file" "--post-data")
  "HTTP client flags that transmit request bodies or files.")

(defparameter *http-sensitive-flags*
  '("-H" "--header" "-u" "--user" "-b" "--cookie" "--oauth2-bearer"
    "-K" "--config" "-n" "--netrc" "--netrc-file" "--netrc-optional"
    "-E" "--cert" "--key" "-A" "--user-agent")
  "HTTP client flags that can attach credentials, custom headers, or hidden config options.")

(defparameter *curl-output-flags*
  '("-o" "--output" "-O" "--remote-name" "--remote-name-all"
    "-D" "--dump-header" "-c" "--cookie-jar")
  "Curl flags that write response data or metadata to local files.")

(defun program-basename (program)
  "Return the final path component of PROGRAM."
  (let ((slash (position #\/ program :from-end t)))
    (if slash (subseq program (1+ slash)) program)))

(defparameter *http-value-flags*
  '("-o" "--output" "-X" "--request" "-H" "--header" "-u" "--user"
    "-b" "--cookie" "-K" "--config" "-E" "--cert" "--key" "-A" "--user-agent"
    "-d" "--data" "--data-raw" "--data-binary" "--data-urlencode" "--data-ascii"
    "--json" "-F" "--form" "--form-string" "-T" "--upload-file"
    "-D" "--dump-header" "-c" "--cookie-jar" "-m" "--max-time"
    "--connect-timeout" "-w" "--write-out" "-x" "--proxy" "-e" "--referer"
    "--post-file" "--post-data" "--oauth2-bearer" "--netrc-file")
  "HTTP client options that consume the following argv token as a non-URL argument.")

(defun extract-schemeless-host (arg)
  "Return the hostname portion of a scheme-less URL argument ARG, or NIL."
  (when (and (stringp arg)
             (plusp (length arg))
             (not (member (char arg 0) '(#\- #\/ #\~ #\. #\@)))
             (not (search "://" arg)))
    (let* ((at (position #\@ arg))
           (after-at (if at (subseq arg (1+ at)) arg))
           (end (position-if (lambda (c) (member c '(#\/ #\? #\#))) after-at))
           (authority (if end (subseq after-at 0 end) after-at))
           (host (if (and (plusp (length authority)) (char= (char authority 0) #\[))
                     (let ((close (position #\] authority)))
                       (if close (subseq authority 0 (1+ close)) authority))
                     (let ((colon (position #\: authority)))
                       (if colon (subseq authority 0 colon) authority)))))
      (when (and (plusp (length host))
                 (or (find #\. host) (string-equal host "localhost") (char= (char host 0) #\[)))
        host))))

(defun extract-external-hosts (argv)
  "Return any non-internal, non-loopback hostnames referenced in ARGV (including scheme-less HTTP client URLs)."
  (let ((external nil)
        (base (program-basename (first argv))))
    (dolist (arg argv)
      (re:do-register-groups (host) (*url-scanner* arg)
        (unless (or (string= host "*") (fs:internal-host-p host))
          (pushnew host external :test #'string-equal))))
    (when (member base '("curl" "wget" "http" "xh") :test #'string=)
      (loop with skip-next = nil
            with past-end = nil
            for arg in (rest argv)
            do (cond
                 (skip-next (setf skip-next nil))
                 ((and (not past-end) (string= arg "--"))
                  (setf past-end t))
                 ((and (not past-end) (member arg *http-value-flags* :test #'string=))
                  (setf skip-next t))
                 ((and (not past-end) (uiop:string-prefix-p "-" arg))
                  nil)
                 (t
                  (let ((host (extract-schemeless-host arg)))
                    (when (and host (not (fs:internal-host-p host)))
                      (pushnew host external :test #'string-equal)))))))
    (nreverse external)))

(defun protected-argument-p (program arg)
  "Return true when ARG references a credential store, secret file, or forbidden path."
  (declare (ignore program))
  (some (lambda (scanner) (not (null (re:scan scanner arg))))
        *protected-command-scanners*))

(defun git-subcommand-and-args (argv)
  "Return (VALUES SUBCOMMAND REMAINING-ARGS) for a git ARGV, skipping global flags."
  (let ((tail (rest argv)))
    (loop while (and tail (uiop:string-prefix-p "-" (first tail)))
          do (let ((flag (pop tail)))
               (when (member flag '("-C" "-c" "--git-dir" "--work-tree" "--namespace")
                             :test #'string=)
                 (pop tail))))
    (values (first tail) (rest tail))))

(defun first-positional-arg (args)
  "Return the first non-flag token in ARGS, or NIL."
  (find-if-not (lambda (arg) (uiop:string-prefix-p "-" arg)) args))

(defun command-approval-key (argv)
  "Return a normalized session-permission key string for ARGV."
  (let* ((base (program-basename (first argv)))
         (args (rest argv)))
    (cond
      ((string= base "git")
       (let ((sub (git-subcommand-and-args argv)))
         (if sub (format nil "git ~a" sub) "git")))
      ((member base *privilege-wrappers* :test #'string=)
       (let ((target (first-positional-arg args)))
         (if target (format nil "~a ~a" base (program-basename target)) base)))
      ((member base *subcommand-programs* :test #'string=)
       (let ((sub (first-positional-arg args)))
         (if sub (format nil "~a ~a" base sub) base)))
      (t base))))

(defun git-injection-flag-p (argv)
  "Return true when git ARGV uses config, exec-path, upload-pack, or output injection flags."
  (let ((tail (rest argv)))
    (loop while (and tail (uiop:string-prefix-p "-" (first tail)))
          do (let ((flag (pop tail)))
               (when (or (string= flag "-c")
                         (uiop:string-prefix-p "-c" flag)
                         (string= flag "--config-env")
                         (uiop:string-prefix-p "--config-env=" flag)
                         (string= flag "--exec-path")
                         (uiop:string-prefix-p "--exec-path=" flag))
                 (return-from git-injection-flag-p t))
               (when (member flag '("-C" "--git-dir" "--work-tree" "--namespace")
                             :test #'string=)
                 (pop tail))))
    (let ((sub-args (rest tail)))
      (loop with skip-next = nil
            for arg in sub-args
            until (string= arg "--")
            do (cond
                 (skip-next (setf skip-next nil))
                 ((member arg '("-m" "--message" "-F" "--file") :test #'string=)
                  (setf skip-next t))
                 ((or (string= arg "--upload-pack")
                      (uiop:string-prefix-p "--upload-pack=" arg)
                      (string= arg "--receive-pack")
                      (uiop:string-prefix-p "--receive-pack=" arg)
                      (string= arg "--output")
                      (uiop:string-prefix-p "--output=" arg)
                      (string= arg "-O")
                      (uiop:string-prefix-p "-O" arg))
                  (return-from git-injection-flag-p t)))))
    nil))

(defun git-branch-read-only-p (args)
  "Return true when git branch ARGS only query or list branches without creating, deleting, or renaming."
  (loop with seen-list-flag = nil
        for arg in args
        do (cond
             ((member arg '("-d" "-D" "-m" "-M" "-c" "-C" "-f" "--delete" "--move" "--copy"
                            "--force" "--set-upstream-to" "-u" "--unset-upstream" "--edit-description")
                      :test #'string=)
              (return-from git-branch-read-only-p nil))
             ((member arg '("-l" "--list" "-a" "--all" "-r" "--remotes" "-v" "-vv" "--verbose"
                            "--show-current" "--merged" "--no-merged" "--contains" "--no-contains"
                            "--color" "--no-color" "--no-abbrev" "-i" "--ignore-case")
                      :test #'string=)
              (setf seen-list-flag t))
             ((or (uiop:string-prefix-p "--sort=" arg)
                  (uiop:string-prefix-p "--format=" arg)
                  (uiop:string-prefix-p "--abbrev=" arg)
                  (uiop:string-prefix-p "--points-at" arg)
                  (uiop:string-prefix-p "--contains=" arg)
                  (uiop:string-prefix-p "--merged=" arg))
              (setf seen-list-flag t))
             ((uiop:string-prefix-p "-" arg)
              (return-from git-branch-read-only-p nil))
             (t
              (unless seen-list-flag
                (return-from git-branch-read-only-p nil)))))
  t)

(defun git-tag-read-only-p (args)
  "Return true when git tag ARGS only list or verify tags without creating or deleting."
  (or (null args)
      (and (not (some (lambda (a)
                        (member a '("-d" "-a" "-m" "-s" "-f" "-u" "--delete" "--annotate"
                                    "--sign" "--force" "--local-user")
                                :test #'string=))
                      args))
           (not (null (intersection args '("-l" "--list" "-v" "--verify" "-n")
                                    :test #'string=))))))

(defun read-only-git-p (argv)
  "Return true when git ARGV is a strictly read-only repository query."
  (when (git-injection-flag-p argv)
    (return-from read-only-git-p nil))
  (multiple-value-bind (subcommand args) (git-subcommand-and-args argv)
    (cond
      ((null subcommand) t)
      ((member subcommand *read-only-git-subcommands* :test #'string=) t)
      ((string= subcommand "branch") (git-branch-read-only-p args))
      ((string= subcommand "tag") (git-tag-read-only-p args))
      ((string= subcommand "reflog")
       (or (null args) (string= (first args) "show")))
      ((string= subcommand "stash")
       (and args (member (first args) '("list" "show") :test #'string=)))
      ((string= subcommand "worktree")
       (and args (string= (first args) "list")))
      ((string= subcommand "remote")
       (or (null args)
           (member (first args) '("-v" "--verbose" "show" "get-url") :test #'string=)))
      ((string= subcommand "config")
       (not (null (intersection args '("--get" "--get-all" "--list" "-l") :test #'string=))))
      (t nil))))

(defun safe-local-git-p (argv)
  "Return true when git ARGV is a reversible local staging or index operation."
  (multiple-value-bind (subcommand args) (git-subcommand-and-args argv)
    (cond
      ((member subcommand '("add" "apply" "mv") :test #'string=) t)
      ((string= subcommand "rm")
       (not (null (member "--cached" args :test #'string=))))
      ((string= subcommand "restore")
       (and (member "--staged" args :test #'string=)
            (not (intersection args '("-W" "--worktree") :test #'string=))))
      ((string= subcommand "reset")
       (not (intersection args '("--hard" "--merge") :test #'string=)))
      ((string= subcommand "stash")
       (or (null args)
           (member (first args) '("push" "save" "apply" "pop" "list" "show") :test #'string=)))
      (t nil))))

(defun destructive-git-p (argv)
  "Return true when git ARGV performs an irreversible history rewrite or forced remote update."
  (multiple-value-bind (subcommand args) (git-subcommand-and-args argv)
    (cond
      ((string= subcommand "filter-branch") t)
      ((string= subcommand "push")
       (not (null (intersection args '("-f" "--force" "--force-with-lease" "--delete" "--mirror")
                                :test #'string=))))
      ((string= subcommand "reset")
       (not (null (member "--hard" args :test #'string=))))
      (t nil))))

(defun flag-matches-any-p (arg flags)
  "Return true when command-line ARG equals or carries a value attached to one of FLAGS."
  (some (lambda (flag)
          (or (string= arg flag)
              (and (> (length flag) 2)
                   (uiop:string-prefix-p (concatenate 'string flag "=") arg))
              (and (= (length flag) 2)
                   (char= (char flag 0) #\-)
                   (not (char= (char flag 1) #\-))
                   (uiop:string-prefix-p flag arg))))
        flags))

(defun short-flag-cluster-contains-p (arg chars)
  "Return true when single-dash short flag token ARG contains any character in CHARS."
  (and (stringp arg)
       (> (length arg) 1)
       (char= (char arg 0) #\-)
       (not (char= (char arg 1) #\-))
       (not (null (some (lambda (c) (find c arg :start 1)) chars)))))

(defun http-sends-data-p (argv)
  "Return true when HTTP client ARGV sends a request body, uploads a file, or uses a mutating method."
  (let ((base (program-basename (first argv)))
        (args (rest argv)))
    (when (member base '("curl" "wget" "http" "xh") :test #'string=)
      (loop for tail on args
            for arg = (first tail)
            until (string= arg "--")
            thereis (or (flag-matches-any-p arg *http-data-flags*)
                        (short-flag-cluster-contains-p arg '(#\d #\F #\T))
                        (and (member arg '("-X" "--request") :test #'string=)
                             (second tail)
                             (not (member (second tail) '("GET" "HEAD") :test #'string-equal)))
                        (and (short-flag-cluster-contains-p arg '(#\X))
                             (let* ((pos (position #\X arg :start 1))
                                    (attached (subseq arg (1+ pos)))
                                    (method (if (plusp (length attached)) attached (second tail))))
                               (and method
                                    (not (member method '("GET" "HEAD") :test #'string-equal)))))
                        (and (uiop:string-prefix-p "--request=" arg)
                             (not (member (subseq arg 10) '("GET" "HEAD") :test #'string-equal))))))))

(defun curl-sensitive-flags-p (argv)
  "Return true when curl ARGV includes headers, auth, cookies, or config-file flags."
  (loop for arg in (rest argv)
        until (string= arg "--")
        thereis (or (flag-matches-any-p arg *http-sensitive-flags*)
                    (short-flag-cluster-contains-p arg '(#\H #\u #\b #\K #\n #\E #\A)))))

(defun curl-writes-file-p (argv)
  "Return true when curl ARGV writes output or headers to disk."
  (loop for arg in (rest argv)
        until (string= arg "--")
        thereis (or (flag-matches-any-p arg *curl-output-flags*)
                    (short-flag-cluster-contains-p arg '(#\o #\O #\D #\c)))))

(defun safe-curl-get-p (argv &key allow-file-write)
  "Return true when ARGV is a plain GET/HEAD curl command with no data, upload, auth, header, or config flags."
  (and (string= (program-basename (first argv)) "curl")
       (not (http-sends-data-p argv))
       (not (curl-sensitive-flags-p argv))
       (or allow-file-write (not (curl-writes-file-p argv)))))

(defun safe-guix-command-p (argv)
  "Return true when guix ARGV is a read-only query or local build command."
  (let ((args (rest argv)))
    (when args
      (let ((sub (first args))
            (sub-args (rest args)))
        (cond
          ((member sub *safe-guix-subcommands* :test #'string=) t)
          ((member sub '("home" "system") :test #'string=)
           (and (member "build" sub-args :test #'string=)
                (not (intersection sub-args '("reconfigure" "deploy" "roll-back" "switch-generation" "delete-generations")
                                   :test #'string=))))
          ((string= sub "package")
           (and (intersection sub-args
                              '("-I" "--list-installed" "-l" "--list-generations"
                                "-A" "--list-available" "--search-paths")
                              :test #'string=)
                (not (intersection sub-args
                                   '("-i" "--install" "-r" "--remove" "-u" "--upgrade"
                                     "-m" "--manifest" "--roll-back" "--switch-generation"
                                     "--delete-generations")
                                   :test #'string=))))
          (t nil))))))

(defun guix-shell-inner-argv (argv)
  "Return the inner command argv after -- for guix shell ARGV, or NIL."
  (let ((base (program-basename (first argv)))
        (args (rest argv)))
    (when (and (string= base "guix")
               args
               (string= (first args) "shell"))
      (let ((sep (member "--" (rest args) :test #'string=)))
        (when (and sep (rest sep))
          (rest sep))))))

(defun safe-sbcl-or-ciel-p (base args)
  "Return true when sbcl or ciel ARGS run a script file or --version without inline --eval/--load."
  (and (not (some (lambda (a)
                    (or (member a '("--eval" "-e" "--load") :test #'string=)
                        (uiop:string-prefix-p "--eval=" a)
                        (uiop:string-prefix-p "--load=" a)))
                  args))
       (or (member "--version" args :test #'string=)
           (and (string= base "sbcl")
                (let ((tail (member "--script" args :test #'string=)))
                  (and tail (second tail) (not (uiop:string-prefix-p "-" (second tail))))))
           (and (string= base "ciel")
                (not (null (member "--no-userinit" args :test #'string=)))
                (not (null (first-positional-arg args)))))))

(defun safe-emacs-batch-p (args)
  "Return true when emacs ARGS use --batch without inline --eval."
  (and (member "--batch" args :test #'string=)
       (not (some (lambda (a)
                    (or (member a '("--eval" "-eval") :test #'string=)
                        (uiop:string-prefix-p "--eval=" a)))
                  args))))

(defun dangerous-inspection-flag-p (base args)
  "Return true when rg, fd, or sort ARGS include preprocessor, exec, or output-write flags."
  (cond
    ((string= base "rg")
     (some (lambda (a) (flag-matches-any-p a '("--pre" "--pre-glob"))) args))
    ((string= base "fd")
     (some (lambda (a)
             (or (flag-matches-any-p a '("-x" "--exec" "-X" "--exec-batch"))
                 (short-flag-cluster-contains-p a '(#\x #\X))))
           args))
    ((string= base "sort")
     (some (lambda (a)
             (or (flag-matches-any-p a '("--compress-program" "-o" "--output"))
                 (short-flag-cluster-contains-p a '(#\o))))
           args))
    (t nil)))

(defun recursive-home-scan-p (argv &optional cwd)
  "Return true when ARGV recursively scans $HOME or / where credential stores reside."
  (let* ((base (program-basename (first argv)))
         (args (rest argv))
         (home (fs:realpath-resolve "~"))
         (always-recursive (member base '("rg" "fd" "tree" "du") :test #'string=))
         (opt-recursive (and (member base '("grep" "egrep" "fgrep" "ls") :test #'string=)
                             (some (lambda (a)
                                     (or (member a '("-r" "-R" "--recursive" "--dereference-recursive")
                                                 :test #'string=)
                                         (short-flag-cluster-contains-p a '(#\r #\R))))
                                   args))))
    (when (or always-recursive opt-recursive)
      (let* ((raw-targets (loop with past-end = nil
                                for arg in args
                                when (and (not past-end) (string= arg "--"))
                                  do (setf past-end t)
                                else when (or past-end (not (uiop:string-prefix-p "-" arg)))
                                  collect arg))
             (path-targets (if (member base '("grep" "egrep" "fgrep" "rg") :test #'string=)
                               (rest raw-targets)
                               raw-targets))
             (effective (or path-targets (list (or cwd (fs:cwd))))))
        (some (lambda (target)
                (let ((real (fs:realpath-resolve target cwd)))
                  (or (string= real home) (string= real "/"))))
              effective)))))

(defun read-only-command-p (argv &optional cwd)
  "Return true when ARGV is a known read-only local inspection or test command."
  (declare (ignore cwd))
  (let ((base (program-basename (first argv)))
        (args (rest argv)))
    (cond
      ((string= base "git") (read-only-git-p argv))
      ((string= base "guix") (safe-guix-command-p argv))
      ((string= base "graphify")
       (and args (member (first args) *read-only-graphify-subcommands* :test #'string=)))
      ((safe-curl-get-p argv :allow-file-write nil) t)
      ((member base '("sbcl" "ciel") :test #'string=)
       (safe-sbcl-or-ciel-p base args))
      ((string= base "emacs")
       (safe-emacs-batch-p args))
      ((member base '("diff" "cmp" "wc" "head" "tail" "stat" "uname" "which" "pwd" "rg" "fd"
                      "ls" "cat" "file" "realpath" "readlink" "dirname" "basename"
                      "id" "hostname" "date" "ps" "df" "du" "free" "tree"
                      "jq" "sort" "uniq" "cut" "tr" "grep" "egrep" "fgrep")
               :test #'string=)
       (not (dangerous-inspection-flag-p base args)))
      (t nil))))

(defun path-strictly-under-tmp-p (target &optional cwd)
  "Return true when both lexical and symlink-resolved TARGET paths lie strictly beneath /tmp/."
  (and (uiop:string-prefix-p "/tmp/" (fs:resolve-path target cwd))
       (uiop:string-prefix-p "/tmp/" (fs:realpath-resolve target cwd))))

(defun rm-targets-in-tmp-p (argv &optional cwd)
  "Return true when ARGV is rm and every target resolves (including symlinks) strictly beneath /tmp/."
  (when (string= (program-basename (first argv)) "rm")
    (let ((targets (remove-if (lambda (a) (uiop:string-prefix-p "-" a)) (rest argv))))
      (and targets
           (every (lambda (target) (path-strictly-under-tmp-p target cwd))
                  targets)))))

(defun safe-local-mutating-command-p (argv &optional cwd)
  "Return true when ARGV is a low-risk local maintenance command safe to auto-allow outside plan mode."
  (let ((base (program-basename (first argv)))
        (args (rest argv)))
    (or (and (string= base "graphify")
             args
             (string= (first args) "update"))
        (safe-curl-get-p argv :allow-file-write t)
        (and (string= base "git") (safe-local-git-p argv))
        (member base '("mkdir" "touch") :test #'string=)
        (rm-targets-in-tmp-p argv cwd))))

(defun recursive-rm-outside-tmp-p (argv &optional cwd)
  "Return true when ARGV invokes recursive rm on any path resolving outside /tmp/."
  (when (string= (program-basename (first argv)) "rm")
    (let* ((args (rest argv))
           (recursive (some (lambda (a)
                              (or (string= a "--recursive")
                                  (short-flag-cluster-contains-p a '(#\r #\R))))
                            args))
           (targets (remove-if (lambda (a) (uiop:string-prefix-p "-" a)) args)))
      (and recursive
           (some (lambda (target) (not (path-strictly-under-tmp-p target cwd)))
                 targets)))))

(defun request-digest (argv cwd &optional repo-summary)
  "Compute a SHA-256 binding digest over exact ARGV, CWD, and optional REPO-SUMMARY."
  (sha256-hex
   (json:stringify
    (json-object "argv" (coerce argv 'vector)
                 "cwd" cwd
                 "repo" (or repo-summary "")))))

(defun classify-command (argv &key (read-only (or *read-only-mode* fs:*read-only-p*)) cwd)
  "Classify ARGV in CWD into (VALUES TIER REASON) where TIER is :DENY, :ALLOW, :AUTO-APPROVE, or :ASK-HUMAN."
  (unless (and (consp argv) (every #'stringp argv) (plusp (length (first argv))))
    (return-from classify-command (values :deny "Command argv must be a nonempty list of strings.")))
  (when (and (stringp cwd) (plusp (length cwd)) (fs:protected-path-p cwd))
    (return-from classify-command
      (values :deny "Command working directory is a protected path.")))
  (let* ((program (first argv))
         (base (program-basename program))
         (args (rest argv))
         (joined (format nil "~{~a~^ ~}" argv)))
    (when (some (lambda (arg) (protected-argument-p base arg)) argv)
      (return-from classify-command
        (values :deny "Command references a protected credential store or .env file.")))
    (when (string= base "pass")
      (return-from classify-command
        (values :deny "Direct password-store access is blocked by policy.")))
    (when (or (re:scan *paste-service-scanner* joined)
              (and (string= base "gh") (member "gist" args :test #'string=)))
      (return-from classify-command
        (values :deny "Posting to paste services or gists is blocked by Data Handling policy.")))
    (when (member base *network-copy-programs* :test #'string=)
      (return-from classify-command
        (values :deny (format nil "Network copy tool ~a is blocked by Data Handling policy." base))))
    (when (http-sends-data-p argv)
      (return-from classify-command
        (values :deny (format nil "HTTP client ~a sending request data or uploads is blocked by Data Handling policy." base))))
    (when (and (string= base "git") (git-injection-flag-p argv))
      (return-from classify-command
        (values :deny "Git config, exec-path, upload-pack, or output injection flags are blocked by policy.")))
    (let ((external (extract-external-hosts argv)))
      (when external
        (return-from classify-command
          (values :ask-human
                  (format nil "Command references external host(s) ~{~a~^, ~} (Data Handling requires explicit approval)."
                          external)))))
    (let ((inner (guix-shell-inner-argv argv)))
      (when inner
        (return-from classify-command
          (classify-command inner :read-only read-only :cwd cwd))))
    (when (and read-only (not (read-only-command-p argv cwd)))
      (return-from classify-command
        (values :deny "Plan mode is active (read-only); mutating external commands are blocked.")))
    (when (member base *privileged-programs* :test #'string=)
      (return-from classify-command
        (values :ask-human
                (format nil "Privileged/system command ~a requires explicit human confirmation." base))))
    (when (and (string= base "git") (destructive-git-p argv))
      (return-from classify-command
        (values :ask-human "Destructive git history or force-push operation requires human confirmation.")))
    (when (recursive-rm-outside-tmp-p argv cwd)
      (return-from classify-command
        (values :ask-human "Recursive rm outside /tmp requires human confirmation.")))
    (when (recursive-home-scan-p argv cwd)
      (return-from classify-command
        (values :ask-human "Recursive scan of $HOME or / requires human confirmation.")))
    (when (read-only-command-p argv cwd)
      (return-from classify-command
        (values :allow "Read-only inspection or local build/test command.")))
    (when (safe-local-mutating-command-p argv cwd)
      (return-from classify-command
        (values :allow "Safe local workspace maintenance command.")))
    (values :auto-approve
            (format nil "Command ~a requires auto-approver evaluation." base))))
