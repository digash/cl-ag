;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defparameter *protected-command-scanners*
  (list (re:create-scanner "(^|[\\s\"'=:/~])(\\.ssh|\\.gnupg|\\.aws|\\.password-store)(/|\"|\\s|$)")
        (re:create-scanner "(^|[\\s\"'/])\\.env(\\.[\\w-]+)?([\"'\\s]|$)")
        (re:create-scanner "(^|[\\s\"'=:])/proc/[^/\\s]+/(environ|mem|maps|pagemap|fd(/|\"|\\s|$))"))
  "Scanners matching credential stores, secret files, and sensitive /proc entries inside command arguments.")

(defparameter *paste-service-scanner*
  (re:create-scanner "\\b(pastebin|transfer\\.sh|0x0\\.st|termbin)\\b" :case-insensitive-mode t)
  "Scanner matching public paste services forbidden by Data Handling policy.")

(defparameter *network-copy-programs*
  '("scp" "sftp" "rsync" "rclone" "ftp" "nc" "ncat" "socat")
  "Programs that transfer files or raw data over the network.")

(defparameter *shell-programs*
  '("sh" "bash" "dash" "zsh" "ksh" "mksh" "ash" "rbash" "fish" "csh" "tcsh")
  "Shell interpreters the host exit never runs.")

(defparameter *wrapper-programs*
  '("env" "busybox" "toybox" "nice" "nohup" "setsid" "timeout" "stdbuf" "time" "xargs"
    "sudo" "doas" "chroot" "unshare" "nsenter" "flock" "ionice" "taskset" "guix")
  "Programs that run another program named in their arguments.")

(defparameter *http-data-flags*
  '("-d" "--data" "--data-raw" "--data-binary" "--data-urlencode" "--data-ascii"
    "--json" "-F" "--form" "--form-string" "-T" "--upload-file" "--post-file" "--post-data")
  "HTTP client flags that transmit request bodies or files.")

(defun program-basename (program)
  "Return the final path component of PROGRAM."
  (let ((slash (position #\/ program :from-end t)))
    (if slash (subseq program (1+ slash)) program)))

(defun command-programs (argv)
  "Return the basenames of the programs ARGV may run: its program and, when that is a wrapper,
every whitespace-separated word of its arguments."
  (let ((base (program-basename (first argv))))
    (if (member base *wrapper-programs* :test #'string=)
        (cons base (loop for arg in (rest argv)
                         append (mapcar #'program-basename
                                        (remove "" (re:split "\\s+" arg) :test #'string=))))
        (list base))))

(defun shell-command-p (argv)
  "Return true when ARGV runs a shell interpreter, directly or through a wrapper such as env or busybox."
  (some (lambda (name) (member name *shell-programs* :test #'string=))
        (command-programs argv)))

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

(defun http-method-mutating-p (method)
  "Return true when HTTP METHOD is present and neither GET nor HEAD."
  (and method (not (member method '("GET" "HEAD") :test #'string-equal))))

(defun http-sends-data-p (argv)
  "Return true when HTTP client ARGV sends a request body, uploads a file, or uses a mutating method."
  (when (member (program-basename (first argv)) '("curl" "wget" "http" "xh") :test #'string=)
    (loop for tail on (rest argv)
          for arg = (first tail)
          until (string= arg "--")
          thereis (or (flag-matches-any-p arg *http-data-flags*)
                      (short-flag-cluster-contains-p arg '(#\d #\F #\T))
                      (and (member arg '("-X" "--request") :test #'string=)
                           (http-method-mutating-p (second tail)))
                      (and (short-flag-cluster-contains-p arg '(#\X))
                           (let ((attached (subseq arg (1+ (position #\X arg :start 1)))))
                             (http-method-mutating-p
                              (if (plusp (length attached)) attached (second tail)))))
                      (and (uiop:string-prefix-p "--request=" arg)
                           (http-method-mutating-p (subseq arg 10)))))))

(defun request-digest (argv cwd &optional repo-summary)
  "Compute a SHA-256 binding digest over exact ARGV, CWD, and optional REPO-SUMMARY."
  (sha256-hex
   (json:stringify
    (json-object "argv" (coerce argv 'vector)
                 "cwd" cwd
                 "repo" (or repo-summary "")))))

(defun fixed-deny-reason (argv &optional cwd)
  "Return the Data Handling reason ARGV run in CWD is denied outright, or NIL when the fixed
denies (pass, network copy programs, paste services, HTTP uploads, protected paths) allow it."
  (let ((programs (command-programs argv))
        (joined (format nil "~{~a~^ ~}" argv)))
    (cond
      ((and (stringp cwd) (plusp (length cwd)) (fs:protected-path-p cwd))
       "Command working directory is a protected path.")
      ((some (lambda (arg) (some (lambda (scanner) (re:scan scanner arg)) *protected-command-scanners*))
             argv)
       "Command references a protected credential store or .env file.")
      ((member "pass" programs :test #'string=)
       "Direct password-store access is blocked by policy.")
      ((or (re:scan *paste-service-scanner* joined)
           (and (string= (first programs) "gh") (member "gist" argv :test #'string=)))
       "Posting to paste services or gists is blocked by Data Handling policy.")
      ((intersection programs *network-copy-programs* :test #'string=)
       "Network copy programs are blocked by Data Handling policy.")
      ((http-sends-data-p argv)
       "HTTP uploads and request bodies are blocked by Data Handling policy."))))
