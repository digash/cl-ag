;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(define-condition cl-ag-error (simple-error) ()
  (:documentation "Base condition for cl-ag runtime, protocol, and policy errors."))

(define-condition agent-aborted (cl-ag-error) ()
  (:documentation "Signaled when an active turn or invocation is cancelled or aborted."))

(define-condition budget-exceeded (cl-ag-error) ()
  (:documentation "Signaled when an invocation exceeds its recursion limit."))

(define-condition policy-denied (cl-ag-error) ()
  (:documentation "Signaled when deterministic policy or approval blocks an operation."))

(defvar *http-request-fn* nil
  "Optional test hook (LAMBDA (URL &KEY METHOD HEADERS BODY STREAM READ-TIMEOUT))
returning (VALUES BODY-OR-STREAM STATUS RESPONSE-HEADERS).")

(defvar *gateway-name* nil
  "When set by a site extension, restrict model selection to this provider.")

(defvar *gateway-base-url* nil
  "Responses API base URL set by the site extension.")

(defvar *gateway-key-variable* "CL_AG_GATEWAY_KEY"
  "Credential variable used by the configured gateway and its MCP servers.")

(defvar *default-model* "gpt-6.2-sol"
  "Model selected in the absence of a catalog or command-line override.")

(defvar *default-reasoning-effort*
  "medium"
  "Default reasoning effort level advertised and sent for reasoning models.")

(defparameter *max-inline-bytes* (* 24 1024)
  "Maximum UTF-8 bytes kept inline for tool and command output before spilling.")

(defparameter *max-inline-lines* 500
  "Maximum lines kept inline for tool and command output before spilling.")

(defun json-object (&rest pairs)
  "Build an equal hash table from alternating string KEY VALUE PAIRS for jzon."
  (let ((table (make-hash-table :test #'equal)))
    (loop for (key value) on pairs by #'cddr
          do (setf (gethash key table) value))
    table))

(defun json-get (object &rest keys)
  "Navigate nested hash-table OBJECT through string KEYS, returning NIL if missing."
  (let ((current object))
    (dolist (key keys current)
      (if (hash-table-p current)
          (setf current (gethash key current))
          (return nil)))))

(defun ca-bundle-path ()
  "Return the configured CA bundle pathname string, or NIL."
  (let ((candidate (or (posix:getenv "SSL_CERT_FILE")
                       (posix:getenv "CURL_CA_BUNDLE")
                       (posix:getenv "AWS_CA_BUNDLE"))))
    (when (and candidate (plusp (length candidate)) (probe-file candidate))
      candidate)))

(defun api-key-entry (variable)
  "Return the pass entry and its encrypted path when available for VARIABLE."
  (let* ((entry (cond ((equal variable "OPENAI_API_KEY") "openai.com/api-key")
                      ((equal variable "ANTHROPIC_API_KEY") "anthropic.com/api-key")))
         (store (or (uiop:getenvp "PASSWORD_STORE_DIR")
                    (uiop:subpathname (user-homedir-pathname) ".password-store/")))
         (path (and entry (uiop:subpathname (uiop:ensure-directory-pathname store)
                                            (concatenate 'string entry ".gpg")))))
    (when (and path (probe-file path))
      (values entry path))))

(defvar *api-key-cache* (make-hash-table :test #'equal)
  "Process-local pass secrets keyed by store directory and entry.")

(defvar *api-key-cache-lock* (bt:make-lock "cl-ag-api-key-cache")
  "Lock serializing pass secret lookup and caching.")

(defun required-api-key (variable)
  "Return VARIABLE's value or the first line of its pass entry, cached by path."
  (or (uiop:getenvp variable)
      (handler-case
          (multiple-value-bind (entry path) (api-key-entry variable)
            (when entry
              (bt:with-lock-held (*api-key-cache-lock*)
                (or (gethash path *api-key-cache*)
                    (let ((secret (uiop:run-program (list "pass" "show" entry)
                                                    :output :line :error-output nil)))
                      (when (plusp (length secret))
                        (setf (gethash path *api-key-cache*) secret)))))))
        (error ()
          (error 'cl-ag-error :format-control "~a could not be read from pass."
                              :format-arguments (list variable))))
      (error 'cl-ag-error :format-control "~a is not set." :format-arguments (list variable))))

(defun http-post-json (url payload &key headers bearer-token want-stream (read-timeout 120))
  "POST JSON-encoded PAYLOAD to URL and return (VALUES BODY-OR-STREAM STATUS HEADERS).
A header in HEADERS replaces the default of the same name."
  (let* ((body (if (stringp payload) payload (json:stringify payload)))
         (defaults (list (cons "Content-Type" "application/json")
                         (cons "Accept" (if want-stream
                                            "text/event-stream, application/json"
                                            "application/json"))))
         (full-headers (append (remove-if (lambda (default)
                                            (assoc (car default) headers :test #'string-equal))
                                          defaults)
                               (when bearer-token
                                 (list (cons "Authorization"
                                             (format nil "Bearer ~a" bearer-token))))
                               headers)))
    (if *http-request-fn*
        (funcall *http-request-fn* url
                 :method :post
                 :headers full-headers
                 :body body
                 :stream want-stream
                 :read-timeout read-timeout)
        (uiop:symbol-call
         '#:dexador '#:request url
         :method :post
         :headers full-headers
         :content body
         :want-stream want-stream
         :keep-alive nil
         :use-connection-pool nil
         :connect-timeout 15
         :read-timeout read-timeout
         :ca-path (ca-bundle-path)))))

(defun http-request (url &key (method :get) headers body)
  "Send METHOD to URL with HEADERS and string BODY through *HTTP-REQUEST-FN* or Dexador and
return (VALUES BODY STATUS HEADERS); an HTTP error status is returned, not signalled."
  (if *http-request-fn*
      (funcall *http-request-fn* url :method method :headers headers :body body
                                     :stream nil :read-timeout 60)
      (handler-bind ((dex:http-request-failed #'dex:ignore-and-continue))
        (dex:request url :method method :headers headers :content body
                         :keep-alive nil :use-connection-pool nil
                         :connect-timeout 15 :read-timeout 60 :ca-path (ca-bundle-path)))))

(defun read-sse-events (stream on-event &key cancel-check)
  "Read Server-Sent Events from character or UTF-8 binary STREAM, invoking ON-EVENT with (EVENT-TYPE DATA).
Stops cleanly at EOF, on data \"[DONE]\", or when CANCEL-CHECK returns true."
  (when (subtypep (stream-element-type stream) '(unsigned-byte 8))
    (setf stream (flexi-streams:make-flexi-stream stream :external-format :utf-8)))
  (let ((event-type nil)
        (data-lines nil))
    (flet ((flush ()
             "Dispatch accumulated SSE event lines to ON-EVENT and reset buffers."
             (when data-lines
               (let ((data (format nil "~{~a~^~%~}" (nreverse data-lines)))
                     (kind (or event-type "message")))
                 (setf event-type nil
                       data-lines nil)
                 (unless (string= data "[DONE]")
                   (funcall on-event kind data))))))
      (loop for raw-line = (read-line stream nil :eof)
            until (eq raw-line :eof)
            do (when (and cancel-check (funcall cancel-check))
                 (error 'agent-aborted :format-control "Stream cancelled."))
               (let ((line (string-right-trim '(#\Return) raw-line)))
                 (cond
                   ((zerop (length line))
                    (flush))
                   ((char= (char line 0) #\:) nil)
                   ((uiop:string-prefix-p "event:" line)
                    (setf event-type (string-left-trim '(#\Space) (subseq line 6))))
                   ((uiop:string-prefix-p "data:" line)
                    (push (string-left-trim '(#\Space) (subseq line 5)) data-lines)))))
      (flush))))

(defun write-private-spill (prefix text)
  "Write TEXT to an exclusively created mode-0600 file in the spill subdirectory of the
project's state directory, where the image can read it, and return its path."
  (let* ((fs::*bypass-guards* t)
         (state (worker-state-directory (or (worker-cwd (ensure-worker-client)) (fs:cwd)))))
    (multiple-value-bind (fd path)
        (posix:mkstemp (format nil "~a/spill/~a-~d-XXXXXX" state prefix (posix:getpid)))
      (let ((stream nil))
        (unwind-protect
             (progn
               (setf stream (sb-sys:make-fd-stream fd :output t :external-format :utf-8))
               (write-string text stream)
               (finish-output stream)
               path)
          (if stream (close stream) (posix:close fd)))))))

(defun boilerplate-line-p (line)
  "Return T when LINE is purely repetitive mechanical build/log boilerplate safe to fold in runs."
  (let ((s (string-left-trim '(#\Space #\Tab) line)))
    (or (and (or (uiop:string-prefix-p "Symlinking /" s)
                 (uiop:string-prefix-p "Removing /" s)
                 (uiop:string-prefix-p "Skipping /" s))
             (not (null (search "... done" s))))
        (uiop:string-prefix-p "Removed /" s)
        (uiop:string-prefix-p "; note:" s)
        (not (null (search "BUFFER-POOL: Refreshing " s)))
        (not (null (search "graph-db buffer-pool.lisp" s)))
        (uiop:string-prefix-p "substitute:" s))))

(defun collapse-boilerplate-lines (text &key (min-run 4))
  "Collapse runs of >= MIN-RUN consecutive mechanical boilerplate lines into a single summary line.
Never touches errors, warnings, stack traces, diffs, or non-boilerplate output."
  (if (or (not (stringp text)) (< (length text) 256))
      text
      (let ((lines (uiop:split-string text :separator '(#\Newline)))
            (out nil)
            (run nil)
            (changed nil))
        (flet ((flush-run ()
                 (when run
                   (let ((n (length run)))
                     (if (>= n min-run)
                         (let* ((first-line (car (last run)))
                                (preview (if (> (length first-line) 72)
                                             (subseq first-line 0 72)
                                             first-line)))
                           (setf changed t)
                           (push (format nil "[~d repetitive lines omitted; first: ~a]" n preview) out))
                         (dolist (l (nreverse run)) (push l out))))
                   (setf run nil))))
          (dolist (line lines)
            (if (boilerplate-line-p line)
                (push line run)
                (progn (flush-run) (push line out))))
          (flush-run))
        (if changed
            (format nil "~{~a~^~%~}" (nreverse out))
            text))))

(defun truncate-utf8-with-spill (prefix text &key (max-bytes *max-inline-bytes*)
                                                  (max-lines *max-inline-lines*)
                                                  (collapse-boilerplate t))
  "Truncate TEXT to MAX-BYTES of UTF-8 and MAX-LINES, spilling full TEXT with WRITE-PRIVATE-SPILL.
When COLLAPSE-BOILERPLATE is true, folds long runs of repetitive mechanical lines before truncation.
Returns (VALUES INLINE-TEXT TRUNCATED-P FULL-PATH)."
  (let* ((raw (or text ""))
         (source (if collapse-boilerplate (collapse-boilerplate-lines raw) raw))
         (bytes 0)
         (lines 0)
         (end 0))
    (loop for char across source
          for code = (char-code char)
          for width = (cond ((< code #x80) 1)
                            ((< code #x800) 2)
                            ((< code #x10000) 3)
                            (t 4))
          while (and (<= (+ bytes width) max-bytes)
                     (< lines max-lines))
          do (incf bytes width)
             (incf end)
             (when (char= char #\Newline)
               (incf lines)))
    (if (= end (length source))
        (values source nil nil)
        (values (subseq source 0 end) t (write-private-spill prefix raw)))))

(defun sha256-hex (text)
  "Return the lowercase hexadecimal SHA-256 digest of UTF-8 string TEXT."
  (let ((octets (sb-ext:string-to-octets text :external-format :utf-8)))
    (crypto:byte-array-to-hex-string (crypto:digest-sequence :sha256 octets))))

(defun iso-timestamp ()
  "Return current UTC time formatted as an ISO-8601 timestamp."
  (multiple-value-bind (sec min hour day month year)
      (decode-universal-time (get-universal-time) 0)
    (format nil "~4,'0d-~2,'0d-~2,'0dT~2,'0d:~2,'0d:~2,'0dZ"
            year month day hour min sec)))
