;;;; -*- mode: lisp -*-

(in-package #:cl-ag-worker)

(defparameter *max-output-bytes* (* 50 1024)
  "Maximum inline byte count returned per REPL evaluation before spilling to /tmp.")

(defparameter *max-output-lines* 2000
  "Maximum inline line count returned per REPL evaluation before spilling to /tmp.")

(defvar *response-stream* nil
  "NDJSON output stream (FD 4 by default) written to by the worker server.")

(defvar *response-lock* (bt:make-lock "cl-ag-worker-response")
  "Serializes NDJSON frame writes on *RESPONSE-STREAM*.")

(defvar *eval-lock* (bt:make-lock "cl-ag-worker-eval")
  "Serializes access to *EVAL-THREAD*.")

(defvar *eval-thread* nil
  "Currently executing evaluation thread, interrupted on cancel or timeout.")

(defvar *repl-package* nil
  "Persistent *PACKAGE* carried across REPL evaluations.")

(defvar *repl-star* nil "Persistent * REPL value.")
(defvar *repl-star2* nil "Persistent ** REPL value.")
(defvar *repl-star3* nil "Persistent *** REPL value.")
(defvar *repl-slash* nil "Persistent / REPL value list.")
(defvar *repl-slash2* nil "Persistent // REPL value list.")
(defvar *repl-slash3* nil "Persistent /// REPL value list.")
(defvar *repl-plus* nil "Persistent + REPL form.")
(defvar *repl-plus2* nil "Persistent ++ REPL form.")
(defvar *repl-plus3* nil "Persistent +++ REPL form.")

(defvar *guards-installed-p* nil
  "True once subprocess, open, and socket guards have been installed.")

(defun send-frame (object)
  "Write OBJECT as a single NDJSON line to *RESPONSE-STREAM*."
  (bt:with-lock-held (*response-lock*)
    (json:stringify object :stream *response-stream*)
    (terpri *response-stream*)
    (finish-output *response-stream*)))

(defun make-json-object (&rest pairs)
  "Build a string-keyed hash table from alternating KEY VALUE pairs for jzon."
  (let ((table (make-hash-table :test #'equal)))
    (loop for (k v) on pairs by #'cddr
          do (setf (gethash k table) v))
    table))

(defclass streaming-capture-stream (gray:fundamental-character-output-stream)
  ((request-id :initarg :request-id :reader stream-request-id)
   (buffer :initform (make-string-output-stream) :reader stream-buffer)
   (chunk :initform (make-string-output-stream) :reader stream-chunk)
   (chunk-size :initform 0 :accessor stream-chunk-size))
  (:documentation "Character output stream that accumulates all output and
streams incremental chunks to the controller."))

(defun flush-chunk (stream)
  "Emit any buffered output in STREAM as a chunk frame on FD 4."
  (when (plusp (stream-chunk-size stream))
    (let ((text (get-output-stream-string (stream-chunk stream))))
      (setf (stream-chunk-size stream) 0)
      (when (plusp (length text))
        (send-frame (make-json-object "type" "chunk"
                                      "id" (stream-request-id stream)
                                      "text" text))))))

(defmethod gray:stream-write-char ((stream streaming-capture-stream) char)
  "Buffer CHAR and flush on newline or 1 KB boundary."
  (write-char char (stream-buffer stream))
  (write-char char (stream-chunk stream))
  (incf (stream-chunk-size stream))
  (when (or (char= char #\Newline) (>= (stream-chunk-size stream) 1024))
    (flush-chunk stream))
  char)

(defmethod gray:stream-write-string ((stream streaming-capture-stream) string &optional start end)
  "Buffer STRING slice and flush on newline or 1 KB boundary."
  (let* ((s (or start 0))
         (e (or end (length string))))
    (write-string string (stream-buffer stream) :start s :end e)
    (write-string string (stream-chunk stream) :start s :end e)
    (incf (stream-chunk-size stream) (- e s))
    (when (or (>= (stream-chunk-size stream) 1024)
              (position #\Newline string :start s :end e))
      (flush-chunk stream))
    string))

(defmethod gray:stream-finish-output ((stream streaming-capture-stream))
  "Flush pending streamed chunk."
  (flush-chunk stream))

(defmethod gray:stream-force-output ((stream streaming-capture-stream))
  "Flush pending streamed chunk."
  (flush-chunk stream))

(defun disable-subprocesses ()
  "Block SBCL and UIOP subprocess primitives so no external binary can be spawned."
  (flet ((forbid (name)
           (lambda (&rest args)
             (declare (ignore args))
             (error 'subprocess-forbidden
                    :format-control "External subprocesses are disabled (~a); use pure SBCL and POSIX."
                    :format-arguments (list name)))))
    (sb-ext:without-package-locks
      (setf (fdefinition 'sb-ext:run-program) (forbid "sb-ext:run-program")
            (fdefinition 'uiop:run-program) (forbid "uiop:run-program")
            (fdefinition 'uiop:launch-program) (forbid "uiop:launch-program")
            (fdefinition 'posix:fork) (forbid "sb-posix:fork")))))

(defun guard-open ()
  "Wrap CL:OPEN, CL/UIOP delete/rename, and low-level POSIX file primitives to enforce protected paths and plan mode."
  (let ((orig-open (fdefinition 'cl:open))
        (orig-delete (fdefinition 'cl:delete-file))
        (orig-rename (fdefinition 'cl:rename-file))
        (orig-uiop-del (fdefinition 'uiop:delete-file-if-exists))
        (orig-uiop-tree (fdefinition 'uiop:delete-directory-tree))
        (orig-posix-open (fdefinition 'posix:open))
        (orig-posix-unlink (fdefinition 'posix:unlink))
        (orig-posix-rmdir (fdefinition 'posix:rmdir))
        (orig-posix-rename (fdefinition 'posix:rename))
        (orig-posix-symlink (fdefinition 'posix:symlink))
        (orig-posix-link (fdefinition 'posix:link)))
    (sb-ext:without-package-locks
      (setf (fdefinition 'cl:open)
            (lambda (filespec &rest args &key (direction :input) &allow-other-keys)
              (unless cl-ag-fs::*bypass-guards*
                (if (member direction '(:output :io))
                    (check-writable filespec)
                    (check-path filespec)))
              (apply orig-open filespec args))
            (fdefinition 'cl:delete-file)
            (lambda (filespec)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable filespec))
              (funcall orig-delete filespec))
            (fdefinition 'cl:rename-file)
            (lambda (filespec new-name)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable filespec)
                (check-writable new-name))
              (funcall orig-rename filespec new-name))
            (fdefinition 'uiop:delete-file-if-exists)
            (lambda (pathspec)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable pathspec))
              (funcall orig-uiop-del pathspec))
            (fdefinition 'uiop:delete-directory-tree)
            (lambda (directory &rest args)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable directory))
              (apply orig-uiop-tree directory args))
            (fdefinition 'posix:open)
            (lambda (pathname flags &optional (mode #o666))
              (unless cl-ag-fs::*bypass-guards*
                (if (plusp (logand flags (logior posix:o-wronly posix:o-rdwr posix:o-creat posix:o-trunc posix:o-append)))
                    (check-writable pathname)
                    (check-path pathname)))
              (funcall orig-posix-open pathname flags mode))
            (fdefinition 'posix:unlink)
            (lambda (pathname)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable pathname))
              (funcall orig-posix-unlink pathname))
            (fdefinition 'posix:rmdir)
            (lambda (pathname)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable pathname))
              (funcall orig-posix-rmdir pathname))
            (fdefinition 'posix:rename)
            (lambda (old new)
              (unless cl-ag-fs::*bypass-guards*
                (check-writable old)
                (check-writable new))
              (funcall orig-posix-rename old new))
            (fdefinition 'posix:symlink)
            (lambda (target linkpath)
              (unless cl-ag-fs::*bypass-guards*
                (check-path target)
                (check-writable linkpath))
              (funcall orig-posix-symlink target linkpath))
            (fdefinition 'posix:link)
            (lambda (old new)
              (unless cl-ag-fs::*bypass-guards*
                (check-path old)
                (check-writable new))
              (funcall orig-posix-link old new))))))

(defun loopback-address-p (address)
  "Return true when socket ADDRESS (IPv4 or IPv6 octet vector) is loopback."
  (and (typep address 'sequence)
       (or (and (= (length address) 4) (= (elt address 0) 127))
           (and (= (length address) 16)
                (loop for i below 15 always (zerop (elt address i)))
                (= (elt address 15) 1)))))

(defun guard-sockets ()
  "Wrap SOCKETS:SOCKET-CONNECT directly to block outbound INET/INET6 connections except loopback."
  (let ((orig-connect (fdefinition 'sockets:socket-connect)))
    (sb-ext:without-package-locks
      (setf (fdefinition 'sockets:socket-connect)
            (lambda (socket &rest address)
              (when (and (not cl-ag-fs::*bypass-guards*)
                         (or (typep socket 'sockets:inet-socket)
                             (typep socket 'sockets:inet6-socket))
                         (not (loopback-address-p (first address))))
                (error 'network-forbidden-error
                       :format-control "Outbound network socket to ~a blocked by Data Handling policy."
                       :format-arguments (list (first address))))
              (apply orig-connect socket address))))))

(defun install-runtime-guards ()
  "Install subprocess, CL:OPEN, and socket guards idempotently."
  (unless *guards-installed-p*
    (load-policy)
    (disable-subprocesses)
    (guard-open)
    (guard-sockets)
    (setf *guards-installed-p* t)))

(defun image-plist-p (value)
  "Return true when VALUE is a tagged image result plist from READ-IMAGE."
  (and (consp value) (eq (first value) :image)
       (stringp (getf (rest value) :mime-type))
       (stringp (getf (rest value) :data))))

(defun diff-plist-p (value)
  "Return true when VALUE is a unified diff plist from EDIT-FILE."
  (and (consp value) (eq (first value) :diff) (stringp (getf value :diff))))

(defun format-result-value (value)
  "Render VALUE concisely for the REPL result list, substituting placeholders for images."
  (cond ((image-plist-p value)
         (format nil "#<IMAGE ~a ~d bytes ~a>"
                 (getf (rest value) :mime-type)
                 (getf (rest value) :bytes)
                 (getf (rest value) :path)))
        ((diff-plist-p value)
         (format nil "Edited ~a (~d edit~:p)"
                 (getf value :path) (or (getf value :edits) 1)))
        (t
         (let ((*print-length* 100)
               (*print-level* 10)
               (*print-pretty* t))
           (prin1-to-string value)))))

(defun spill-full-output (id text)
  "Write full TEXT to an exclusively created private log in TMPDIR (or /tmp) and return its path."
  (let* ((cl-ag-fs::*bypass-guards* t)
         (tmp-dir (string-right-trim "/" (or (posix:getenv "TMPDIR") "/tmp"))))
    (multiple-value-bind (fd path)
        (posix:mkstemp (format nil "~a/cl-ag-lisp-~d-~a-XXXXXX" tmp-dir (posix:getpid) id))
      (let ((stream nil))
        (unwind-protect
             (progn
               (setf stream (sb-sys:make-fd-stream fd :output t :external-format :utf-8))
               (write-string text stream)
               (finish-output stream)
               path)
          (if stream (close stream) (posix:close fd)))))))

(defun truncate-output (id text)
  "Limit TEXT by UTF-8 bytes and lines, retaining partial long lines and spilling the full text."
  (let ((bytes 0) (lines 0) (end 0))
    (loop for char across text
          for code = (char-code char)
          for width = (cond ((< code #x80) 1) ((< code #x800) 2)
                            ((< code #x10000) 3) (t 4))
          while (and (<= (+ bytes width) *max-output-bytes*)
                     (< lines *max-output-lines*))
          do (incf bytes width)
             (incf end)
             (when (char= char #\Newline) (incf lines)))
    (if (= end (length text))
        (values text nil nil)
        (values (subseq text 0 end) t (spill-full-output id text)))))

(defun checked-tool-arguments (arguments fields)
  "Validate JSON ARGUMENTS against (NAME TYPE DEFAULT) FIELDS and return ordered values."
  (unless (hash-table-p arguments)
    (error 'fs-error :format-control "Tool arguments must be a JSON object."))
  (maphash (lambda (key value)
             (declare (ignore value))
             (unless (assoc key fields :test #'equal)
               (error 'fs-error :format-control "Unknown tool argument: ~s."
                                :format-arguments (list key))))
           arguments)
  (loop for (name type default) in fields
        collect (multiple-value-bind (value present) (gethash name arguments)
                  (unless present
                    (when (eq default :required)
                      (error 'fs-error :format-control "Missing tool argument: ~a."
                                       :format-arguments (list name)))
                    (setf value default))
                  (unless (typep value type)
                    (error 'fs-error :format-control "Tool argument ~a must have type ~s."
                                     :format-arguments (list name type)))
                  value)))

(defun tool-result-lines (lines limit)
  "Render at most LIMIT result LINES, reporting empty or limited searches explicitly."
  (if lines
      (format nil "~{~a~%~}~a" (subseq lines 0 (min limit (length lines)))
              (if (> (length lines) limit)
                  (format nil "[Results limited to ~d rows; narrow the search or raise limit.]~%" limit)
                  ""))
      "No results."))

(defun dispatch-tool (name arguments)
  "Call an allowlisted :cl-ag-fs helper with validated JSON data, never reading or evaluating source."
  (cond
    ((equal name "read")
     (destructuring-bind (path offset limit image)
         (checked-tool-arguments arguments '(("path" string :required)
                                             ("offset" (integer 1 *) 1)
                                             ("limit" (integer 1 10000) 2000)
                                             ("image" boolean nil)))
       (if image (read-image path) (read-file path :offset offset :limit limit))))
    ((equal name "write")
     (destructuring-bind (path content)
         (checked-tool-arguments arguments '(("path" string :required)
                                             ("content" string :required)))
       (write-file path content)
       (format nil "Wrote ~a." path)))
    ((equal name "edit")
     (destructuring-bind (path edits)
         (checked-tool-arguments arguments '(("path" string :required)
                                             ("edits" (and vector (not string)) :required)))
       (when (zerop (length edits))
         (error 'fs-error :format-control "edits must contain at least one replacement."))
       (edit-file* path
                   (loop for edit across edits
                         collect (destructuring-bind (old new)
                                     (checked-tool-arguments edit '(("oldText" string :required)
                                                                    ("newText" string :required)))
                                   (cons old new))))))
    ((equal name "ls")
     (destructuring-bind (path hidden limit)
         (checked-tool-arguments arguments '(("path" string ".")
                                             ("hidden" boolean nil)
                                             ("limit" (integer 1 10000) 500)))
       (tool-result-lines (ls path :all hidden) limit)))
    ((equal name "find")
     (destructuring-bind (pattern path hidden limit max-depth)
         (checked-tool-arguments arguments '(("pattern" string :required)
                                             ("path" string ".")
                                             ("hidden" boolean nil)
                                             ("limit" (integer 1 10000) 500)
                                             ("maxDepth" (or null (integer 0 *)) nil)))
       (unless (uiop:directory-exists-p (check-path path))
         (error 'fs-error :format-control "Not a directory: ~a." :format-arguments (list path)))
       (tool-result-lines (find-files path :name pattern :hidden hidden
                                          :max-depth max-depth :limit (1+ limit)) limit)))
    ((equal name "grep")
     (destructuring-bind (pattern path glob literal ignore-case context limit hidden)
         (checked-tool-arguments arguments '(("pattern" string :required)
                                             ("path" string ".")
                                             ("glob" (or null string) nil)
                                             ("literal" boolean nil)
                                             ("ignoreCase" boolean nil)
                                             ("context" (integer 0 1000) 0)
                                             ("limit" (integer 1 10000) 200)
                                             ("hidden" boolean nil)))
       (tool-result-lines (grep pattern path :glob glob :fixed literal :ignore-case ignore-case
                                            :context context :limit (1+ limit) :hidden hidden)
                          limit)))
    (t (error 'fs-error :format-control "Unknown structured tool: ~s."
                       :format-arguments (list name)))))

(defun evaluation-error-text (condition phase form-number)
  "Describe CONDITION with its reading/evaluation PHASE, form number, and package."
  (format nil "While ~a form ~d in ~a: ~a~%Effects before the error are not rolled back."
          phase form-number (package-name *package*) condition))

(defun format-backtrace (stack)
  "Format the top 15 frames of DISSECT stack STACK concisely."
  (with-output-to-string (out)
    (loop for frame in stack
          for idx from 0 below 15
          do (format out "~2d: ~a~%" idx (dissect:present frame nil)))))

(defun eval-request (id code timeout &key tool-call)
  "Evaluate CODE or dispatch TOOL-CALL data using the same timeout and result lifecycle."
  (let ((capture (make-instance 'streaming-capture-stream :request-id id))
        (images nil)
        (diff-text nil)
        (values-list nil)
        (ok t)
        (error-text nil)
        (backtrace-text nil)
        (phase "reading")
        (form-number 0))
    (flet ((run-eval ()
             "Read and evaluate each form in the package left by the previous form."
             (let ((*package* (or *repl-package* (find-package '#:cl-ag-user)))
                   (*standard-output* capture)
                   (*error-output* capture)
                   (*trace-output* capture)
                   (* *repl-star*)
                   (** *repl-star2*)
                   (*** *repl-star3*)
                   (/ *repl-slash*)
                   (// *repl-slash2*)
                   (/// *repl-slash3*)
                   (+ *repl-plus*)
                   (++ *repl-plus2*)
                   (+++ *repl-plus3*))
               (unwind-protect
                    (handler-bind
                        ((error
                           (lambda (condition)
                             (unless (typep condition '(or sb-ext:timeout eval-interrupted))
                               (setf ok nil
                                     error-text (if tool-call
                                                    (format nil "Tool ~s: ~a~@[~%~a~]" (gethash "name" tool-call) condition
                                                            (when (equal (gethash "name" tool-call) "edit")
                                                              "For structured edit, oldText/newText are JSON strings, not Lisp expressions; JSON newline escapes work normally."))
                                                    (evaluation-error-text condition phase form-number))
                                     backtrace-text
                                     (unless (typep condition '(or fs-error file-error reader-error end-of-file
                                                                   posix:syscall-error))
                                       (format-backtrace (dissect:stack))))
                               (return-from run-eval)))))
                      (if tool-call
                          (setf values-list (list (dispatch-tool (gethash "name" tool-call)
                                                                (gethash "arguments" tool-call))))
                          (with-input-from-string (in code)
                            (loop with eof = (gensym "EOF")
                                  for form = (progn (setf phase "reading")
                                                    (incf form-number)
                                                    (read in nil eof))
                                  until (eq form eof)
                                  do (setf phase "evaluating"
                                           +++ ++ ++ + + form)
                                     (let ((vals (multiple-value-list (eval form))))
                                       (setf /// // // / / vals
                                             *** ** ** * * (first vals)
                                             values-list vals))))))
                 (setf *repl-package* *package*
                       *repl-star* * *repl-star2* ** *repl-star3* ***
                       *repl-slash* / *repl-slash2* // *repl-slash3* ///
                       *repl-plus* + *repl-plus2* ++ *repl-plus3* +++)))))
      (handler-case
          (if (and timeout (plusp timeout))
              (sb-ext:with-timeout timeout (run-eval))
              (run-eval))
        (sb-ext:timeout ()
          (setf ok nil
                error-text (format nil "Evaluation timed out after ~a seconds." timeout)))
        (eval-interrupted (condition)
          (setf ok nil
                error-text (princ-to-string condition)))))
    (flush-chunk capture)
    (when ok
      (dolist (val values-list)
        (cond ((image-plist-p val)
               (push (make-json-object "mimeType" (getf (rest val) :mime-type)
                                       "data" (getf (rest val) :data))
                     images))
              ((diff-plist-p val)
               (setf diff-text (getf val :diff))))))
    (let ((text (get-output-stream-string (stream-buffer capture))))
      (when (and tool-call ok (not images))
        (setf text (or diff-text (first values-list) "")
              values-list nil))
      (multiple-value-bind (output truncated full-path) (truncate-output id text)
        (when (and tool-call diff-text)
          (setf diff-text output output ""))
        (send-frame
         (make-json-object
          "type" "result"
          "id" id
          "ok" (if ok t nil)
          "output" output
          "values" (coerce (mapcar #'format-result-value values-list) 'vector)
          "images" (coerce (nreverse images) 'vector)
          "diff" (or diff-text "")
          "error" (or error-text "")
          "backtrace" (or backtrace-text "")
          "truncated" (if truncated t nil)
          "fullOutputPath" (or full-path "")
          "package" (package-name (or *repl-package* (find-package '#:cl-ag-user)))
          "cwd" (cwd)))))))

(defun interrupt-active-eval ()
  "Interrupt the active evaluation thread without killing the REPL worker."
  (bt:with-lock-held (*eval-lock*)
    (when (and *eval-thread* (bt:thread-alive-p *eval-thread*))
      (ignore-errors
        (sb-thread:interrupt-thread
         *eval-thread*
         (lambda ()
           (error 'eval-interrupted :format-control "Evaluation interrupted.")))))))

(defun handle-request (req)
  "Dispatch one decoded NDJSON request hash table."
  (let ((op (gethash "op" req))
        (id (gethash "id" req)))
    (cond
      ((member op '("eval" "tool") :test #'equal)
       (let ((code (or (gethash "code" req) ""))
             (timeout (gethash "timeout" req)))
         (bt:with-lock-held (*eval-lock*)
           (setf *eval-thread*
                 (bt:make-thread
                  (lambda ()
                    (unwind-protect
                         (eval-request id code timeout :tool-call (when (equal op "tool") req))
                      (bt:with-lock-held (*eval-lock*)
                        (setf *eval-thread* nil))))
                  :name "cl-ag-worker-eval")))))
      ((string= op "interrupt")
       (interrupt-active-eval))
      ((string= op "set-mode")
       (setf *read-only-p* (eq (gethash "readOnly" req) t))
       (send-frame (make-json-object "type" "mode" "id" id
                                     "readOnly" (if *read-only-p* t nil))))
      ((string= op "state")
       (send-frame (make-json-object "type" "state" "id" id
                                     "pid" (posix:getpid)
                                     "package" (package-name (or *repl-package* (find-package '#:cl-ag-user)))
                                     "cwd" (cwd)
                                     "readOnly" (if *read-only-p* t nil)
                                     "dynamicUsageBytes" (sb-kernel:dynamic-usage))))
      ((string= op "quit")
       (send-frame (make-json-object "type" "bye" "id" id))
       (sb-ext:exit :code 0 :abort t))
      (t
       (send-frame (make-json-object "type" "result" "id" id "ok" nil
                                     "error" (format nil "Unknown op: ~a" op)))))))

(defun run-self-test ()
  "Verify zero-toolchain boot, subprocess blocking, policy guards, and core helpers."
  (install-runtime-guards)
  (assert (handler-case (progn (sb-ext:run-program "true" nil) nil)
            (subprocess-forbidden () t)))
  (assert (handler-case (progn (uiop:run-program '("true")) nil)
            (subprocess-forbidden () t)))
  (assert (handler-case (progn (read-file "~/.ssh/id_rsa") nil)
            (protected-path-error () t)))
  (assert (equal 3 (gethash "a" (json:parse "{\"a\":3}"))))
  (assert (plusp (length (ps))))
  (assert (stringp (getf (uname) :version)))
  (format t "PASS: cl-ag worker self-test.~%")
  (sb-ext:exit :code 0))

(defun main ()
  "Entrypoint for cl-ag --worker: --self-test, --stdio, optional --cwd DIR, or default FD 3/4 server."
  (let* ((args (rest sb-ext:*posix-argv*))
         (stdio-p (member "--stdio" args :test #'string=))
         (self-test-p (member "--self-test" args :test #'string=))
         (cwd-tail (member "--cwd" args :test #'string=))
         (start-cwd (when (and cwd-tail (second cwd-tail)) (second cwd-tail))))
    (when self-test-p
      (run-self-test))
    (install-runtime-guards)
    (when (and start-cwd (plusp (length start-cwd)))
      (ignore-errors (cd start-cwd)))
    (setf *repl-package* (find-package '#:cl-ag-user)
          *response-stream* (if stdio-p
                                *standard-output*
                                (sb-sys:make-fd-stream 4 :output t :buffering :line
                                                         :external-format :utf-8)))
    (let ((in (if stdio-p
                  *standard-input*
                  (sb-sys:make-fd-stream 3 :input t :external-format :utf-8))))
      (send-frame (make-json-object "type" "ready"
                                    "pid" (posix:getpid)
                                    "package" (package-name *repl-package*)
                                    "cwd" (cwd)))
      (loop for line = (read-line in nil)
            while line
            when (plusp (length (string-trim '(#\Space #\Tab #\Return) line)))
              do (handler-case (handle-request (json:parse line))
                   (error (condition)
                     (send-frame (make-json-object "type" "protocol-error"
                                                   "error" (princ-to-string condition)))))))))
