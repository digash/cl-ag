;;;; -*- mode: lisp -*-

(in-package #:cl-ag-worker)

(defparameter *max-output-bytes* (* 24 1024)
  "Maximum inline byte count returned per REPL evaluation before spilling to TMPDIR.")

(defparameter *max-output-lines* 500
  "Maximum inline line count returned per REPL evaluation before spilling to TMPDIR.")

(defvar *response-stream* nil
  "NDJSON output stream (FD 4 by default) written to by the worker server.")

(defvar *response-lock* (bt:make-lock "cl-ag-worker-response")
  "Serializes NDJSON frame writes on *RESPONSE-STREAM*.")

(defvar *eval-lock* (bt:make-lock "cl-ag-worker-eval")
  "Serializes access to *EVAL-THREADS*.")

(defvar *eval-threads* (make-hash-table)
  "Running evaluation threads by request id, interrupted on cancel or timeout.")

(defvar *main-thread* nil
  "Main NDJSON dispatch thread of the worker process.")

(defvar *previous-invoke-debugger-hook* nil
  "Previous SB-EXT:*INVOKE-DEBUGGER-HOOK* saved before installing WORKER-INVOKE-DEBUGGER-HOOK.")

(defun worker-invoke-debugger-hook (condition me)
  "Abort non-main background threads on unhandled errors instead of letting
SB-DEBUG::DEBUGGER-DISABLED-HOOK exit the entire SBCL worker process.
Preserves Sly's dynamic *DEBUGGER-HOOK* when attached."
  (declare (ignore me))
  (when (and (null *debugger-hook*)
             *main-thread*
             (not (eq sb-thread:*current-thread* *main-thread*)))
    (ignore-errors
      (format *error-output* "~&[cl-ag-worker] Unhandled error in background thread ~a: ~a~%"
              (sb-thread:thread-name sb-thread:*current-thread*) condition)
      (finish-output *error-output*))
    (sb-thread:abort-thread))
  (when *previous-invoke-debugger-hook*
    (funcall *previous-invoke-debugger-hook* condition *previous-invoke-debugger-hook*)))

(defun install-worker-debugger-hook ()
  "Wrap SB-EXT:*INVOKE-DEBUGGER-HOOK* idempotently so background thread errors do not halt the worker."
  (unless (eq sb-ext:*invoke-debugger-hook* #'worker-invoke-debugger-hook)
    (setf *previous-invoke-debugger-hook* sb-ext:*invoke-debugger-hook*
          sb-ext:*invoke-debugger-hook* #'worker-invoke-debugger-hook)))

(defvar *source-directory* nil
  "Store directory of the cl-ag sources this image's code was built or last reloaded from, or
NIL when unknown.")

(defvar *session-id* nil
  "Id of the session whose evaluation is running, so (CONTEXT) finds that session's context.")

(defvar *contexts* (make-hash-table :test #'equal)
  "Each session's context by session id: the list of message plists the controller sends the model.")

(defvar *call-lock* (bt:make-lock "cl-ag-worker-calls")
  "Guards *CALLS* and *NEXT-CALL-ID*.")

(defvar *call-replied* (bt:make-condition-variable :name "cl-ag-worker-calls")
  "Notified whenever a controller reply arrives.")

(defvar *calls* (make-hash-table)
  "Pending calls to the controller by id; each value is NIL until the reply arrives.")

(defvar *next-call-id* 0
  "Last id given to a call to the controller.")

(defvar *slynk-channel-close-lock* (bt:make-recursive-lock "cl-ag-slynk-channel-close")
  "Serializes closing Slynk channels; see the CLOSE-CHANNEL method.")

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
  (let ((tmp-dir (string-right-trim "/" (or (posix:getenv "TMPDIR") "/tmp"))))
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

(defun worker-boilerplate-line-p (line)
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

(defun worker-collapse-boilerplate (text &key (min-run 4))
  "Collapse runs of >= MIN-RUN consecutive mechanical boilerplate lines in REPL stdout."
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
            (if (worker-boilerplate-line-p line)
                (push line run)
                (progn (flush-run) (push line out))))
          (flush-run))
        (if changed
            (format nil "~{~a~^~%~}" (nreverse out))
            text))))

(defun utf8-measure-and-slice (source max-bytes max-lines)
  "Return (VALUES PREFIX TRUNCATED-P USED-BYTES USED-LINES) for SOURCE capped at MAX-BYTES and MAX-LINES."
  (let ((bytes 0) (lines 0) (end 0))
    (loop for char across source
          for code = (char-code char)
          for width = (cond ((< code #x80) 1) ((< code #x800) 2)
                            ((< code #x10000) 3) (t 4))
          while (and (<= (+ bytes width) max-bytes)
                     (< lines max-lines))
          do (incf bytes width)
             (incf end)
             (when (char= char #\Newline) (incf lines)))
    (if (= end (length source))
        (values source nil bytes lines)
        (values (subseq source 0 end) t bytes lines))))

(defun truncate-output (id text &key collapse-boilerplate)
  "Limit TEXT by UTF-8 bytes and lines, retaining partial long lines and spilling the full text."
  (let* ((raw (or text ""))
         (source (if collapse-boilerplate (worker-collapse-boilerplate raw) raw)))
    (multiple-value-bind (prefix truncated-p)
        (utf8-measure-and-slice source *max-output-bytes* *max-output-lines*)
      (if (not truncated-p)
          (values prefix nil nil)
          (values prefix t (spill-full-output id raw))))))

(defun truncate-formatted-values (formatted-values max-bytes max-lines &key leading-newline-p)
  "Truncate list of rendered value strings FORMATTED-VALUES to fit MAX-BYTES and MAX-LINES,
accounting for the `=> ` prefix and newlines used by FORMAT-WORKER-FRAME.
Returns (VALUES KEPT-VALUES TRUNCATED-P)."
  (let ((rem-bytes max-bytes)
        (rem-lines max-lines)
        (kept nil)
        (truncated nil)
        (first-p t))
    (dolist (val formatted-values)
      (let ((overhead-bytes (+ 3 (if (and first-p (not leading-newline-p)) 0 1)))
            (overhead-lines (if (and first-p (not leading-newline-p)) 0 1)))
        (when (or (< rem-bytes overhead-bytes) (< rem-lines overhead-lines))
          (setf truncated t)
          (return))
        (decf rem-bytes overhead-bytes)
        (decf rem-lines overhead-lines)
        (setf first-p nil)
        (multiple-value-bind (prefix val-trunc used-bytes used-lines)
            (utf8-measure-and-slice val rem-bytes rem-lines)
          (when (or (not val-trunc) (plusp (length prefix)))
            (push prefix kept))
          (decf rem-bytes used-bytes)
          (decf rem-lines used-lines)
          (when val-trunc
            (setf truncated t)
            (return)))))
    (values (nreverse kept) truncated)))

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

(defun file-text (path)
  "Return the text of existing file PATH, or NIL when it does not exist or cannot be read."
  (when (probe-file path)
    (ignore-errors (uiop:read-file-string path))))

(defun dispatch-tool (name arguments)
  "Call an allowlisted :cl-ag-fs helper with validated JSON data, never reading or evaluating source.
For write and edit, a second value is the plist (:OLD-TEXT :NEW-TEXT) of the file's text before
and after, OLD-TEXT being NIL for a new file."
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
       (let ((old (file-text (check-path path))))
         (write-file path content)
         (values (format nil "Wrote ~a." path) (list :old-text old :new-text content)))))
    ((equal name "edit")
     (destructuring-bind (path edits)
         (checked-tool-arguments arguments '(("path" string :required)
                                             ("edits" (and vector (not string)) :required)))
       (when (zerop (length edits))
         (error 'fs-error :format-control "edits must contain at least one replacement."))
       (let* ((old (file-text (check-path path)))
              (diff (edit-file* path
                                (loop for edit across edits
                                      collect (destructuring-bind (old new)
                                                  (checked-tool-arguments edit '(("oldText" string :required)
                                                                                 ("newText" string :required)))
                                                (cons old new))))))
         (values diff (list :old-text old :new-text (file-text (getf diff :path)))))))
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

(defun eval-request (id code timeout &key tool-call session)
  "Evaluate CODE, with *SESSION-ID* bound to SESSION, or dispatch TOOL-CALL data using the same
timeout and result lifecycle, and return the result frame."
  (let ((capture (make-instance 'streaming-capture-stream :request-id id))
        (images nil)
        (diff-text nil)
        (change nil)
        (values-list nil)
        (ok t)
        (error-text nil)
        (backtrace-text nil)
        (phase "reading")
        (form-number 0))
    (flet ((run-eval ()
             "Read and evaluate each form in the package left by the previous form."
             (let ((*package* (or *repl-package* (find-package '#:cl-ag-user)))
                   (*session-id* session)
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
                          (multiple-value-bind (result file-change)
                              (dispatch-tool (gethash "name" tool-call) (gethash "arguments" tool-call))
                            (setf values-list (list result) change file-change))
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
    (let* ((text (get-output-stream-string (stream-buffer capture)))
           (formatted-values (unless (and tool-call ok (not images))
                               (mapcar #'format-result-value values-list))))
      (when (and tool-call ok (not images))
        (setf text (or diff-text (first values-list) "")
              values-list nil))
      (let* ((raw (or text ""))
             (source (if (not tool-call) (worker-collapse-boilerplate raw) raw)))
        (multiple-value-bind (output out-truncated used-bytes used-lines)
            (utf8-measure-and-slice source *max-output-bytes* *max-output-lines*)
          (multiple-value-bind (kept-values val-truncated)
              (if formatted-values
                  (truncate-formatted-values formatted-values
                                             (max 0 (- *max-output-bytes* used-bytes))
                                             (max 0 (- *max-output-lines* used-lines))
                                             :leading-newline-p (plusp (length output)))
                  (values nil nil))
            (let* ((truncated (or out-truncated val-truncated))
                   (full-path
                     (when truncated
                       (spill-full-output
                        id
                        (if formatted-values
                            (with-output-to-string (out)
                              (when (plusp (length raw))
                                (write-string (string-right-trim '(#\Newline) raw) out)
                                (terpri out))
                              (format out "=> ~{~a~^~%=> ~}" formatted-values))
                            raw)))))
              (when (and tool-call diff-text)
                (setf diff-text output output ""))
              (make-json-object
                "type" "result"
                "id" id
                "oldText" (or (getf change :old-text) 'null)
                "newText" (or (getf change :new-text) 'null)
                "ok" (if ok t nil)
                "output" output
                "values" (coerce kept-values 'vector)
                "images" (coerce (nreverse images) 'vector)
                "diff" (or diff-text "")
                "error" (or error-text "")
                "backtrace" (or backtrace-text "")
                "truncated" (if truncated t nil)
                "fullOutputPath" (or full-path "")
                "package" (package-name (or *repl-package* (find-package '#:cl-ag-user)))
                "cwd" (cwd)))))))))

(defun interrupt-eval (target)
  "Interrupt the evaluation started by request TARGET without stopping the image."
  (let ((thread (bt:with-lock-held (*eval-lock*) (gethash target *eval-threads*))))
    (when (and thread (bt:thread-alive-p thread))
      (ignore-errors
        (sb-thread:interrupt-thread
         thread
         (lambda ()
           (error 'eval-interrupted :format-control "Evaluation interrupted.")))))))

(defun context (&optional (session-id *session-id*))
  "Return the context of SESSION-ID, by default the session whose evaluation is running: the
list of message plists the controller sends the model. The controller reads it before each
model call, adopts a changed one when it is well formed and reverts it otherwise."
  (values (gethash session-id *contexts*)))

(defun (setf context) (messages &optional (session-id *session-id*))
  "Replace the context of SESSION-ID with the list MESSAGES."
  (setf (gethash session-id *contexts*) messages))

(defun context-reply (req)
  "Return the context frame answering REQ: set-context stores the printed list in its
\"context\" field; get-context returns the stored context printed readably, null when the
session has none, or an error when it cannot be printed readably."
  (let ((id (gethash "id" req))
        (session (gethash "session" req)))
    (with-standard-io-syntax
      (let ((*read-eval* nil)
            (*print-pretty* nil)
            (*print-readably* t))
        (if (equal (gethash "op" req) "set-context")
            (progn (setf (context session) (read-from-string (gethash "context" req)))
                   (make-json-object "type" "context" "id" id))
            (multiple-value-bind (messages present) (gethash session *contexts*)
              (handler-case
                  (make-json-object "type" "context" "id" id
                                    "context" (if present (prin1-to-string messages) 'null))
                (error (condition)
                  (make-json-object "type" "context" "id" id "context" 'null
                                    "error" (princ-to-string condition))))))))))

(defun call-controller (name &rest pairs)
  "Send the controller a call frame naming function NAME with JSON argument PAIRS, wait for its
reply, and return the reply's value; signal an error with the controller's message when refused."
  (let ((id (bt:with-lock-held (*call-lock*)
              (let ((id (incf *next-call-id*)))
                (setf (gethash id *calls*) nil)
                id))))
    (unwind-protect
         (progn
           (send-frame (make-json-object "type" "call" "id" id "name" name
                                         "arguments" (apply #'make-json-object pairs)))
           (let ((reply (bt:with-lock-held (*call-lock*)
                          (loop until (gethash id *calls*)
                                do (bt:condition-wait *call-replied* *call-lock*))
                          (gethash id *calls*))))
             (if (gethash "ok" reply)
                 (gethash "value" reply)
                 (error "~a" (gethash "error" reply)))))
      (bt:with-lock-held (*call-lock*)
        (remhash id *calls*)))))

(defun host-exit (argv &key cwd timeout)
  "Run host program ARGV, a list of strings, through the controller, outside the sandbox and
without a shell; shells are refused. In auto mode the controller's fixed denies and site
approver judge the call; in bypassPermissions it runs unchecked. CWD defaults to the image's
working directory and TIMEOUT to the controller's. Returns a plist with :OK, :EXIT-CODE,
:TIMED-OUT, :OUTPUT, :TRUNCATED and :FULL-OUTPUT-PATH; signals an error when refused."
  (let ((value (call-controller "host-exit" "argv" (coerce argv 'vector)
                                "cwd" (or cwd (cwd)) "timeout" timeout)))
    (list :ok (gethash "ok" value)
          :exit-code (gethash "exitCode" value)
          :timed-out (gethash "timedOut" value)
          :output (gethash "output" value)
          :truncated (gethash "truncated" value)
          :full-output-path (gethash "fullOutputPath" value))))

(defun mcp-call-tool (server tool &optional arguments)
  "Call TOOL on configured MCP SERVER with ARGUMENTS, a JSON object hash table, through the
controller, which holds the gateway key and judges mutating calls like a host exit. Returns the
parsed JSON result; signals an error when refused."
  (call-controller "mcp-call" "server" server "tool" tool
                   "arguments" (or arguments (make-json-object))))

(defun handle-request (req)
  "Dispatch one decoded NDJSON request hash table."
  (let ((op (gethash "op" req))
        (id (gethash "id" req)))
    (cond
      ((member op '("eval" "tool") :test #'equal)
       (let ((code (or (gethash "code" req) ""))
             (timeout (gethash "timeout" req))
             (session (gethash "session" req)))
         (bt:with-lock-held (*eval-lock*)
           (setf (gethash id *eval-threads*)
                 (bt:make-thread
                  (lambda ()
                    (unwind-protect
                         (send-frame (eval-request id code timeout
                                                   :tool-call (when (equal op "tool") req)
                                                   :session session))
                      (bt:with-lock-held (*eval-lock*)
                        (remhash id *eval-threads*))))
                  :name "cl-ag-worker-eval")))))
      ((string= op "interrupt")
       (interrupt-eval (gethash "target" req)))
      ((member op '("get-context" "set-context") :test #'equal)
       (send-frame (context-reply req)))
      ((string= op "reply")
       (bt:with-lock-held (*call-lock*)
         (when (nth-value 1 (gethash id *calls*))
           (setf (gethash id *calls*) req)
           (bt:condition-notify *call-replied*))))
      ((string= op "state")
       (send-frame (make-json-object "type" "state" "id" id
                                     "pid" (posix:getpid)
                                     "package" (package-name (or *repl-package* (find-package '#:cl-ag-user)))
                                     "cwd" (cwd)
                                     "dynamicUsageBytes" (sb-kernel:dynamic-usage))))
      ((string= op "dump")
       (unwind-protect
            (send-frame (make-json-object "type" "dump" "id" id
                                          "error" (save-image (gethash "path" req))))
         (sb-ext:exit :code 1 :abort t)))
      ((string= op "quit")
       (send-frame (make-json-object "type" "bye" "id" id))
       (sb-ext:exit :code 0 :abort t))
      (t
       (send-frame (make-json-object "type" "result" "id" id "ok" nil
                                     "error" (format nil "Unknown op: ~a" op)))))))

(defun run-self-test ()
  "Verify that the worker starts, refuses protected paths, and runs its core helpers."
  (assert (handler-case (progn (read-file "~/.ssh/id_rsa") nil)
            (protected-path-error () t)))
  (assert (equal 3 (gethash "a" (json:parse "{\"a\":3}"))))
  (assert (plusp (length (ps))))
  (assert (stringp (getf (uname) :version)))
  (format t "PASS: cl-ag worker self-test.~%")
  (sb-ext:exit :code 0))

(defun start-slynk (state-dir)
  "Start Slynk on a free localhost port, write the port to STATE-DIR/slynk-port, and return it."
  (let ((port (slynk:create-server :port 0 :dont-close t)))
    (with-open-file (out (format nil "~a/slynk-port" (string-right-trim "/" state-dir))
                         :direction :output :if-exists :supersede)
      (format out "~d~%" port))
    port))

(defmethod slynk::close-channel :around ((channel slynk::channel) &key force)
  "Close CHANNEL only while it is open. Slynk 1.0.43 closes an mrepl channel twice on a graceful
Sly disconnect, from the channel's thread after :teardown and from its sentinel with FORCE, and
the second close signals an error in the sentinel, where Slynk's debugger hook fails and SBCL
halts."
  (declare (ignore force))
  (bt:with-recursive-lock-held (*slynk-channel-close-lock*)
    (when (slynk::find-channel (slynk::channel-id channel))
      (call-next-method))))

(defun stop-other-threads ()
  "Stop the lparallel kernel and terminate and join every thread but the current one: Slynk's,
the evaluations' and any they started."
  (loop repeat 5
        do (stop-lparallel-kernel)
           (let ((threads (remove sb-thread:*current-thread* (sb-thread:list-all-threads))))
             (unless threads (return))
             (mapc #'sb-thread:terminate-thread threads)
             (dolist (thread threads)
               (sb-thread:join-thread thread :default nil)))))

(defun reset-slynk ()
  "Close the sockets of Slynk's servers and connections, whose threads are stopped, and forget
them and its sentinel, so START-SLYNK starts Slynk afresh."
  (dolist (connection slynk::*connections*)
    (close (slynk::connection-socket-io connection) :abort t))
  (dolist (server slynk::*servers*)
    (slynk-backend:close-socket (first server)))
  (setf slynk::*connections* nil
        slynk::*servers* nil)
  (slynk-backend:register-thread 'slynk::sentinel nil))

(defun save-image (path)
  "Stop Slynk and the evaluation threads, disconnecting Sly, and save the image as the executable
PATH, which ends the process; started, it runs MAIN with the state kept. Returns the reason when
the image could not be saved; SBCL leaves it unfit to continue then."
  (stop-other-threads)
  (reset-slynk)
  (handler-case
      (sb-ext:save-lisp-and-die path :executable t :toplevel #'main :save-runtime-options t)
    (error (condition)
      (princ-to-string condition))))

(defun dump-image ()
  "Ask the controller to dump the image to the project's state directory once no request is
running, and return T at once. The dump stops Slynk, disconnecting Sly, and the evaluation
threads; the image then restarts from the dump with its state, Slynk on a new port."
  (values (call-controller "dump")))

(defun main ()
  "Entrypoint for cl-ag --worker and for an image saved by SAVE-IMAGE, whose REPL state it keeps:
--self-test, --stdio, optional --cwd DIR, optional --state-dir DIR (starts Slynk and writes its
port there), or default FD 3/4 server. Requests may hold strings of any length, such as a long
session's context; one that fails is answered by a protocol-error frame with its id."
  (let* ((args (rest sb-ext:*posix-argv*))
         (stdio-p (member "--stdio" args :test #'string=))
         (self-test-p (member "--self-test" args :test #'string=))
         (cwd-tail (member "--cwd" args :test #'string=))
         (start-cwd (when (and cwd-tail (second cwd-tail)) (second cwd-tail)))
         (state-dir (second (member "--state-dir" args :test #'string=))))
    (when self-test-p
      (run-self-test))
    (setf *main-thread* sb-thread:*current-thread*)
    (install-worker-debugger-hook)
    (load-policy)
    ;; ~/.cache/common-lisp is read-only here, so ASDF alone compiles into STATE-DIR's cache.
    (uiop:call-image-restore-hook)
    (when state-dir
      (setf asdf:*user-cache* (list (format nil "~a/cache/common-lisp/" (string-right-trim "/" state-dir))
                                    :implementation)))
    (asdf:clear-output-translations)
    (when (and start-cwd (plusp (length start-cwd)))
      (ignore-errors (cd start-cwd)))
    (setf *repl-package* (or *repl-package* (find-package '#:cl-ag-user))
          *response-stream* (if stdio-p
                                *standard-output*
                                (sb-sys:make-fd-stream 4 :output t :buffering :line
                                                         :external-format :utf-8)))
    (when state-dir
      (start-slynk state-dir))
    (let ((in (if stdio-p
                  *standard-input*
                  (sb-sys:make-fd-stream 3 :input t :external-format :utf-8))))
      (send-frame (make-json-object "type" "ready"
                                    "pid" (posix:getpid)
                                    "package" (package-name *repl-package*)
                                    "cwd" (cwd)
                                    "source" (or *source-directory* 'null)))
      (loop for line = (read-line in nil)
            while line
            when (plusp (length (string-trim '(#\Space #\Tab #\Return) line)))
              do (let ((req nil))
                   (handler-case (handle-request (setf req (json:parse line :max-string-length nil)))
                     (error (condition)
                       (send-frame (make-json-object "type" "protocol-error"
                                                     "id" (and (hash-table-p req) (gethash "id" req))
                                                     "error" (princ-to-string condition))))))))))
