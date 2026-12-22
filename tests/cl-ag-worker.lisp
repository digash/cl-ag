(load (merge-pathnames "support.lisp" *load-truename*))
(require :sb-bsd-sockets)

(defpackage :cl-ag-worker-tests
  (:use :cl :test-support)
  (:documentation "Run with:
ciel --no-userinit tests/cl-ag-worker.lisp /path/to/cl-ag
Exercises cl-ag --worker under PATH=\"\" over the NDJSON protocol."))

(in-package :cl-ag-worker-tests)

(defun start-worker (binary dir &rest args)
  "Spawn BINARY --worker --stdio with extra ARGS in DIR with an empty PATH."
  (uiop:launch-program
   (list* "env" "-i" (format nil "HOME=~a" (uiop:getenv "HOME")) binary "--worker" "--stdio" args)
   :directory dir
   :input :stream
   :output :stream
   :error-output :interactive))

(defun send-json (proc alist)
  "Write ALIST as a JSON line to PROC's stdin."
  (let ((stream (uiop:process-info-input proc)))
    (yason:encode (alexandria:alist-hash-table alist :test #'equal) stream)
    (terpri stream)
    (finish-output stream)))

(defun read-json (proc)
  "Read one NDJSON line from PROC's stdout as a hash table."
  (let ((line (read-line (uiop:process-info-output proc) nil :eof)))
    (when (eq line :eof)
      (error "Unexpected EOF reading from cl-ag --worker."))
    (handler-case (yason:parse line)
      (error (e) (error "Failed to parse JSON line ~S: ~a" line e)))))

(defun wait-for-result (proc id)
  "Read frames from PROC until the result frame for ID arrives, returning (VALUES RESULT CHUNKS)."
  (loop with chunks = nil
        for msg = (read-json proc)
        for type = (gethash "type" msg)
        when (string= type "chunk")
          do (push (gethash "text" msg) chunks)
        when (and (string= type "result") (eql (gethash "id" msg) id))
          do (return (values msg (nreverse chunks)))))

(defun eval-code (proc id code &key timeout)
  "Send an eval request to PROC and wait for its result frame."
  (send-json proc (append (list (cons "id" id) (cons "op" "eval") (cons "code" code))
                          (when timeout (list (cons "timeout" timeout)))))
  (wait-for-result proc id))

(defun call-tool (proc id name arguments)
  "Send a structured tool request to PROC and await its result frame."
  (send-json proc (list (cons "id" id) (cons "op" "tool")
                        (cons "name" name) (cons "arguments" arguments)))
  (wait-for-result proc id))

(defun tool-arguments (&rest fields)
  "Build a JSON object from alternating field names and values."
  (let ((object (make-hash-table :test #'equal)))
    (loop for (name value) on fields by #'cddr do (setf (gethash name object) value))
    object))

(defun make-tiny-png (path)
  "Write a minimal 1x1 PNG file at PATH for read-image testing."
  (let ((bytes #(#x89 #x50 #x4E #x47 #x0D #x0A #x1A #x0A
                 #x00 #x00 #x00 #x0D #x49 #x48 #x44 #x52
                 #x00 #x00 #x00 #x01 #x00 #x00 #x00 #x01
                 #x08 #x02 #x00 #x00 #x00 #x90 #x77 #x53
                 #xDE #x00 #x00 #x00 #x0C #x49 #x44 #x41
                 #x54 #x08 #xD7 #x63 #xF8 #xCF #xC0 #x00
                 #x00 #x03 #x01 #x01 #x00 #x18 #xDD #x8D
                 #xB0 #x00 #x00 #x00 #x00 #x49 #x45 #x4E
                 #x44 #xAE #x42 #x60 #x82)))
    (with-open-file (out path :direction :output :if-exists :supersede
                              :element-type '(unsigned-byte 8))
      (write-sequence bytes out))))

(defun check-usage-regressions (evaluate root)
  "Check sequential reading, recovery diagnostics, safe edits, and mode preservation.
EVALUATE accepts Lisp source and returns a decoded result frame; ROOT is scratch space."
  (let ((package (format nil "WORKER-USAGE-~d" (get-internal-real-time)))
        (path (namestring (merge-pathnames "usage.txt" root))))
    (unwind-protect
         (let ((result
                 (funcall evaluate
                          (format nil "(defpackage ~s (:use :cl) (:documentation \"Temporary package for usage regressions.\")) (in-package ~s) (defparameter *local* 42 \"Fixture value for package switching.\") (list ~a::*local* (package-name (symbol-package '*local*)))"
                                  package package package))))
           (assert (gethash "ok" result))
           (assert (string= package (gethash "package" result)))
           (assert (equal (list (format nil "(42 ~s)" package))
                          (coerce (gethash "values" result) 'list))))
      (funcall evaluate (format nil "(in-package :cl-ag-user) (when (find-package ~s) (delete-package ~s))"
                                package package)))
    (let ((result (funcall evaluate "(values 2 3) (list * /)")))
      (assert (gethash "ok" result))
      (assert (equal '("(2 (2 3))") (coerce (gethash "values" result) 'list))))
    (let ((result (funcall evaluate "(defparameter *usage-effect* 0 \"Fixture counter for partial evaluation.\") (incf *usage-effect*) (error \"fixture failure\") (incf *usage-effect*)")))
      (assert (not (gethash "ok" result)))
      (assert (search "evaluating form 3" (gethash "error" result)))
      (assert (search "not rolled back" (gethash "error" result)))
      (assert (plusp (length (gethash "backtrace" result)))))
    (assert (equal '("1") (coerce (gethash "values" (funcall evaluate "*usage-effect*")) 'list)))
    (let ((result (funcall evaluate "(setf *usage-effect* 5) (")))
      (assert (not (gethash "ok" result)))
      (assert (search "reading form 2" (gethash "error" result)))
      (assert (string= "" (gethash "backtrace" result))))
    (assert (equal '("5") (coerce (gethash "values" (funcall evaluate "*usage-effect*")) 'list)))
    (let ((result (funcall evaluate (format nil "(ls ~s)" (namestring (merge-pathnames "absent/" root))))))
      (assert (not (gethash "ok" result)))
      (assert (search "evaluating form 1" (gethash "error" result)))
      (assert (string= "" (gethash "backtrace" result))))
    (write-text path (format nil "before~%after"))
    (let ((result (funcall evaluate (format nil "(edit-file ~s \"before\\nafter\" \"wrong\")" path))))
      (assert (not (gethash "ok" result)))
      (assert (search "backslash-n" (gethash "error" result)))
      (assert (search "~%" (gethash "error" result)))
      (assert (string= "" (gethash "backtrace" result)))
      (assert (string= (format nil "before~%after") (uiop:read-file-string path))))
    (dolist (code (list (format nil "(edit-file ~s \"\" \"bad\")" path)
                       (format nil "(edit-file ~s \"\" \"bad\" :all t)" path)
                       (format nil "(edit-file* ~s '((\"before\" \"bad\")))" path)))
      (let ((result (funcall evaluate code)))
        (assert (not (gethash "ok" result)))
        (assert (search "dotted pairs" (gethash "error" result)))
        (assert (string= (format nil "before~%after") (uiop:read-file-string path)))))
    (let ((result (funcall evaluate
                           (format nil "(edit-file ~s (format nil \"before~~%after\") \"fixed\")" path))))
      (assert (gethash "ok" result))
      (assert (string= "fixed" (uiop:read-file-string path))))
    (dolist (mode '(#o755 #o600))
      (let ((result
              (funcall evaluate
                       (format nil "(write-file ~s \"old\") (posix:chmod ~s ~d) (edit-file ~s \"old\" \"new\") (getf (stat ~s) :mode)"
                               path path mode path path))))
        (assert (gethash "ok" result))
        (assert (equal (list (princ-to-string mode)) (coerce (gethash "values" result) 'list)))))
    (assert (gethash "ok" (funcall evaluate "(makunbound '*usage-effect*)")))))

(defun check-structured-tools (call root)
  "Exercise JSON-only tool calls through CALL, using ROOT for all real files."
  (let* ((path (namestring (merge-pathnames "file \"quoted\".txt" root)))
         (payload (format nil "first~%\"quoted\" \\ literal #.(error \"must remain data\") λ~%"))
         (image (namestring (merge-pathnames "structured.png" root))))
    (assert (gethash "ok" (funcall call "write" (tool-arguments "path" path "content" payload))))
    (assert (string= payload (uiop:read-file-string path)))
    (let ((result (funcall call "read" (tool-arguments "path" path))))
      (assert (gethash "ok" result))
      (assert (string= payload (gethash "output" result)))
      (assert (zerop (length (gethash "values" result)))))
    (let ((result (funcall call "read" (tool-arguments "path" path "offset" 2 "limit" 1))))
      (assert (gethash "ok" result))
      (assert (search "quoted" (gethash "output" result)))
      (assert (not (search "first" (gethash "output" result)))))
    (sb-posix:chmod path #o755)
    (let ((result (funcall call "edit"
                           (tool-arguments "path" path "edits"
                                           (vector (tool-arguments "oldText" "first" "newText" "updated")
                                                   (tool-arguments "oldText" "quoted" "newText" "changed"))))))
      (assert (gethash "ok" result))
      (assert (search "+updated" (gethash "diff" result)))
      (assert (string= payload (gethash "oldText" result)))
      (assert (string= (uiop:read-file-string path) (gethash "newText" result)))
      (assert (= #o755 (logand #o777 (sb-posix:stat-mode (sb-posix:stat path))))))
    (let ((before (uiop:read-file-string path))
          (result (funcall call "edit"
                           (tool-arguments "path" path "edits"
                                           (vector (tool-arguments "oldText" "updated" "newText" "wrong")
                                                   (tool-arguments "oldText" "absent" "newText" "wrong"))))))
      (assert (not (gethash "ok" result)))
      (assert (string= before (uiop:read-file-string path))))
    (dolist (request (list (list "read" (tool-arguments "path" path "code" "(error \"not data\")"))
                           (list "read" (tool-arguments "path" path "offset" 0))
                           (list "read" (tool-arguments "path" 3))
                           (list "write" (tool-arguments "path" path))
                           (list "edit" (tool-arguments "path" path "edits" #()))
                           (list "eval" (tool-arguments "code" "(+ 1 2)"))))
      (assert (not (gethash "ok" (apply call request)))))
    (let ((protected (namestring (merge-pathnames ".git/config" root))))
      (dolist (name '("read" "write" "edit" "ls" "find" "grep"))
        (let ((args (tool-arguments "path" protected)))
          (cond ((equal name "write") (setf (gethash "content" args) "blocked"))
                ((equal name "edit") (setf (gethash "edits" args) (vector (tool-arguments "oldText" "a" "newText" "b"))))
                ((member name '("find" "grep") :test #'equal) (setf (gethash "pattern" args) "*")))
          (let ((result (funcall call name args)))
            (assert (not (gethash "ok" result)))
            (assert (search "protected path" (gethash "error" result)))))))
    (dolist (name '("ls" "find" "grep"))
      (let* ((args (tool-arguments "path" (namestring root)))
             (ignored (when (member name '("find" "grep") :test #'equal)
                        (setf (gethash "pattern" args) (if (equal name "find") "*.txt" "must remain data"))))
             (result (funcall call name args)))
        (declare (ignore ignored))
        (assert (gethash "ok" result))
        (assert (search "quoted" (gethash "output" result)))))
    (let ((result (funcall call "grep" (tool-arguments "path" path "pattern" "#.(error" "literal" t))))
      (assert (gethash "ok" result))
      (assert (search "must remain data" (gethash "output" result))))
    (write-text (merge-pathnames "second.txt" root) (format nil "updated~%"))
    (dolist (name '("ls" "find" "grep"))
      (let ((args (tool-arguments "path" (namestring root) "limit" 1)))
        (when (member name '("find" "grep") :test #'equal)
          (setf (gethash "pattern" args) (if (equal name "find") "*.txt" "updated")))
        (let ((result (funcall call name args)))
          (assert (gethash "ok" result))
          (assert (search "Results limited" (gethash "output" result))))))
    (make-tiny-png image)
    (let ((result (funcall call "read" (tool-arguments "path" image "image" t))))
      (assert (gethash "ok" result))
      (assert (= 1 (length (gethash "images" result)))))
    (let ((long (make-string 30000 :initial-element #\λ)))
      (assert (gethash "ok" (funcall call "write" (tool-arguments "path" path "content" long))))
      (let* ((result (funcall call "read" (tool-arguments "path" path)))
             (spill (gethash "fullOutputPath" result)))
        (unwind-protect
             (progn
               (assert (gethash "ok" result))
               (assert (gethash "truncated" result))
               (assert (<= (length (sb-ext:string-to-octets (gethash "output" result) :external-format :utf-8)) 51200))
               (assert (= #o600 (logand #o777 (sb-posix:stat-mode (sb-posix:stat (coerce spill 'simple-string))))))
               (assert (string= long (uiop:read-file-string spill))))
          (when (and spill (plusp (length spill)) (probe-file spill)) (delete-file spill))))
      (let* ((result (funcall call "edit" (tool-arguments "path" path "edits"
                                                         (vector (tool-arguments "oldText" long "newText" (make-string 30000 :initial-element #\μ))))))
             (spill (gethash "fullOutputPath" result)))
        (unwind-protect
             (progn
               (assert (gethash "ok" result))
               (assert (gethash "truncated" result))
               (assert (<= (length (sb-ext:string-to-octets (gethash "diff" result) :external-format :utf-8)) 51200))
               (assert (string= "" (gethash "output" result))))
          (when (and spill (plusp (length spill)) (probe-file spill)) (delete-file spill)))))))

(defun read-frame-of-type (proc type)
  "Read frames from PROC until one of TYPE arrives and return it."
  (loop for frame = (read-json proc)
        when (equal type (gethash "type" frame))
          return frame))

(defun answer-call (proc name reply)
  "Read the image's next call frame from PROC, check it names NAME, answer it with the alist
REPLY, and return the call frame."
  (let ((call (read-frame-of-type proc "call")))
    (assert (equal name (gethash "name" call)))
    (send-json proc (append (list (cons "op" "reply") (cons "id" (gethash "id" call))) reply))
    call))

(defun check-large-context-and-refused-request (proc)
  "Verify that the protocol worker PROC stores and returns a context printed longer than 1 MiB,
and answers a request it cannot handle with a protocol-error frame carrying that request's id."
  (let ((printed (format nil "((:ROLE :USER :CONTENT ~s))" (make-string 1200000 :initial-element #\a))))
    (send-json proc (list (cons "id" 3006) (cons "op" "set-context") (cons "session" "big")
                          (cons "context" printed)))
    (assert (eql 3006 (gethash "id" (read-frame-of-type proc "context"))))
    (send-json proc '(("id" . 3007) ("op" . "get-context") ("session" . "big")))
    (assert (equal printed (gethash "context" (read-frame-of-type proc "context")))))
  (send-json proc '(("id" . 3008) ("op" . "set-context") ("session" . "bad") ("context" . "((:ROLE")))
  (let ((refused (read-frame-of-type proc "protocol-error")))
    (assert (eql 3008 (gethash "id" refused)))
    (assert (plusp (length (gethash "error" refused))))))

(defun check-contexts-and-calls (proc)
  "Exercise session contexts, calls forwarded to the controller, and concurrent evaluation
with per-request interrupts against the protocol worker PROC."
  (send-json proc '(("id" . 3000) ("op" . "set-context") ("session" . "s1")
                    ("context" . "((:ROLE :USER :CONTENT \"hi\"))")))
  (assert (eql 3000 (gethash "id" (read-frame-of-type proc "context"))))
  (send-json proc '(("id" . 3001) ("op" . "eval") ("session" . "s1")
                    ("code" . "(setf (context) (append (context) (list (list :role :assistant :content \"yo\")))) (length (context))")))
  (assert (equal '("2") (gethash "values" (wait-for-result proc 3001))))
  (send-json proc '(("id" . 3002) ("op" . "get-context") ("session" . "s1")))
  (let ((messages (read-from-string (gethash "context" (read-frame-of-type proc "context")))))
    (assert (= 2 (length messages)))
    (assert (equal "yo" (getf (second messages) :content))))
  (send-json proc '(("id" . 3003) ("op" . "get-context") ("session" . "absent")))
  (assert (not (stringp (gethash "context" (read-frame-of-type proc "context")))))
  (assert (gethash "ok" (eval-code proc 3004 "(setf (context \"s2\") (list (make-hash-table))) t")))
  (send-json proc '(("id" . 3005) ("op" . "get-context") ("session" . "s2")))
  (assert (plusp (length (gethash "error" (read-frame-of-type proc "context")))))
  (check-large-context-and-refused-request proc)
  (send-json proc '(("id" . 3010) ("op" . "eval") ("code" . "(host-exit '(\"git\" \"status\"))")))
  (let ((call (answer-call proc "host-exit"
                           (list (cons "ok" t)
                                 (cons "value" (tool-arguments "ok" t "exitCode" 0 "output" "clean"))))))
    (assert (equal '("git" "status") (coerce (gethash "argv" (gethash "arguments" call)) 'list))))
  (let ((result (wait-for-result proc 3010)))
    (assert (gethash "ok" result))
    (assert (search ":OUTPUT \"clean\"" (first (gethash "values" result)))))
  (send-json proc '(("id" . 3011) ("op" . "eval") ("code" . "(host-exit '(\"git\" \"push\"))")))
  (answer-call proc "host-exit" (list (cons "ok" 'yason:false)
                                      (cons "error" "Host exit blocked (no-approver): none")))
  (let ((result (wait-for-result proc 3011)))
    (assert (not (gethash "ok" result)))
    (assert (search "Host exit blocked" (gethash "error" result))))
  (send-json proc '(("id" . 3012) ("op" . "eval") ("code" . "(values (gethash \"issues\" (mcp-call-tool \"jira\" \"jira_search\")))")))
  (let ((call (answer-call proc "mcp-call" (list (cons "ok" t)
                                                 (cons "value" (tool-arguments "issues" "DEMO-1"))))))
    (assert (equal "jira" (gethash "server" (gethash "arguments" call)))))
  (assert (equal '("\"DEMO-1\"") (gethash "values" (wait-for-result proc 3012))))
  (send-json proc '(("id" . 3020) ("op" . "eval") ("code" . "(loop (sleep 0.05))")))
  (assert (equal '("3") (gethash "values" (eval-code proc 3021 "(+ 1 2)"))))
  (send-json proc '(("id" . 3022) ("op" . "interrupt") ("target" . 3020)))
  (assert (search "interrupted" (gethash "error" (wait-for-result proc 3020)))))

(defun run-tests (binary root)
  "Exercise all REPL features, helpers, protected paths, interrupts, and truncation against BINARY."
  (make-tiny-png (merge-pathnames "pixel.png" root))
  (let ((bin-file (merge-pathnames "blob.bin" root)))
    (with-open-file (out bin-file :direction :output :if-exists :supersede
                                  :element-type '(unsigned-byte 8))
      (write-sequence #(65 66 0 67 68) out)))
  (dotimes (i 20)
    (write-text (merge-pathnames (format nil "many/file-~2,'0d.txt" i) root)
                (format nil "line one~%needle-~d here~%line three~%" i)))
  (write-text (merge-pathnames ".git/secret" root) "needle-hidden")
  (let ((proc (start-worker binary root)))
    (unwind-protect
         (progn
           (let ((ready (read-json proc)))
             (assert (string= "ready" (gethash "type" ready)))
             (assert (string= "CL-AG-USER" (gethash "package" ready))))
           (let ((r1 (eval-code proc 1 "(defparameter *answer* 40) (+ *answer* 2)")))
             (assert (gethash "ok" r1))
             (assert (equal '("42") (gethash "values" r1))))
           (let ((r2 (eval-code proc 2 "(+ *answer* *)")))
             (assert (gethash "ok" r2))
             (assert (equal '("82") (gethash "values" r2))))
           (let ((r3 (eval-code proc 3 "(write-file \"hello.txt\" (format nil \"alpha~%beta~%gamma~%\"))")))
             (assert (gethash "ok" r3)))
           (let ((r4 (eval-code proc 4 "(list (read-file \"@hello.txt\" :offset 2 :limit 1) (read-file \"@hello.txt\" :offset 2 :limit 1 :numbers t))")))
             (assert (gethash "ok" r4))
             (assert (search "\"beta" (first (gethash "values" r4))))
             (assert (search "2: beta" (first (gethash "values" r4)))))
           (let ((r5 (eval-code proc 5 "(edit-file \"hello.txt\" \"beta\" \"BETA\")")))
             (assert (gethash "ok" r5))
             (assert (search "-beta" (gethash "diff" r5)))
             (assert (search "+BETA" (gethash "diff" r5))))
           (let ((r6 (eval-code proc 6 "(edit-file* \"hello.txt\" '((\"alpha\" . \"A\") (\"gamma\" . \"G\")))")))
             (assert (gethash "ok" r6))
             (assert (search "+G" (gethash "diff" r6))))
           (let ((r7 (eval-code proc 7 "(read-image \"pixel.png\")")))
             (assert (gethash "ok" r7))
             (let ((imgs (gethash "images" r7)))
               (assert (= 1 (length imgs)))
               (assert (string= "image/png" (gethash "mimeType" (first imgs))))
               (assert (plusp (length (gethash "data" (first imgs)))))
               (assert (search "#<IMAGE image/png" (first (gethash "values" r7))))))
           (let ((r8 (eval-code proc 8 "(length (grep \"needle-\" :glob \"*.txt\"))")))
             (assert (gethash "ok" r8))
             (assert (equal '("20") (gethash "values" r8))))
           (let ((r9 (eval-code proc 9 "(find-files \"many\" :name \"file-0*.txt\")")))
             (assert (gethash "ok" r9))
             (assert (search "file-00.txt" (first (gethash "values" r9)))))
           (let ((r10 (eval-code proc 10 "(let ((d (json:parse \"{\\\"items\\\":[{\\\"price\\\":7}]}\"))) (list (accesses d \"items\" 0 \"price\") (jp:get d \"/items/0/price\") (gethash \"x\" (yaml:parse \"x: 9\")) (-> 3 (+ 4) (* 2)) (num:parse-number \"3.5\") (fset:size (fset:set 1 2 2)) (sql:with-open-database (db \":memory:\") (sql:execute-single db \"select 1 + 2\")) (bind (((a b) '(10 20))) (+ a b))))")))
             (assert (gethash "ok" r10))
             (assert (equal '("(7 7 9 14 3.5 2 3 30)") (gethash "values" r10))))
           (let ((r11 (eval-code proc 11 "(sb-ext:process-exit-code (sb-ext:run-program sb-ext:*runtime-pathname* '(\"--help\") :output nil))")))
             (assert (gethash "ok" r11))
             (assert (equal '("0") (gethash "values" r11))))
           (let ((r13 (eval-code proc 13 "(read-file \"~/.ssh/id_rsa\")")))
             (assert (not (gethash "ok" r13)))
             (assert (search "protected path" (gethash "error" r13))))
           (let ((r13c (eval-code proc 131 "(read-file \"/proc/self/environ\")")))
             (assert (not (gethash "ok" r13c)))
             (assert (search "protected path" (gethash "error" r13c))))
           (send-json proc '(("id" . 19) ("op" . "eval") ("code" . "(loop (sleep 0.05))")))
           (sleep 0.15)
           (send-json proc '(("id" . 20) ("op" . "interrupt") ("target" . 19)))
           (let ((r19 (wait-for-result proc 19)))
             (assert (not (gethash "ok" r19)))
             (assert (search "interrupted" (gethash "error" r19))))
           (let ((r21 (eval-code proc 21 "(+ *answer* 1)")))
             (assert (gethash "ok" r21))
             (assert (equal '("41") (gethash "values" r21))))
           (let ((r22 (eval-code proc 22 "(sleep 5)" :timeout 0.2)))
             (assert (not (gethash "ok" r22)))
             (assert (search "timed out" (gethash "error" r22))))
           (multiple-value-bind (r23 chunks)
               (eval-code proc 23 "(dotimes (i 2200) (format t \"row-~d~%\" i))")
             (assert (gethash "ok" r23))
             (assert (plusp (length chunks)))
             (assert (gethash "truncated" r23))
             (let ((spill (gethash "fullOutputPath" r23)))
               (assert (plusp (length spill)))
               (assert (probe-file spill))
               (delete-file spill)))
           (let ((id 24))
             (check-usage-regressions
              (lambda (code)
                "Run one usage regression against the persistent protocol worker."
                (eval-code proc (incf id) code))
              root)
             (check-structured-tools
              (lambda (name arguments)
                "Run a JSON-only tool regression against the protocol worker."
                (call-tool proc (incf id) name arguments))
              root))
           (assert (gethash "ok" (eval-code proc 2000 "(values 17 18)")))
           (assert (gethash "ok" (call-tool proc 2001 "ls" (tool-arguments "path" (namestring root)))))
           (assert (equal '("(17 (17 18))") (gethash "values" (eval-code proc 2002 "(list * /)"))))
           (check-contexts-and-calls proc)
           (send-json proc '(("id" . 24) ("op" . "quit")))
           (assert (string= "bye" (gethash "type" (read-json proc)))))
      (ignore-errors (uiop:terminate-process proc)))))

(defun slynk-eval (port code)
  "Send CODE to Slynk on 127.0.0.1:PORT as one interactive-eval request and return its reply text."
  (let ((socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (sb-bsd-sockets:socket-connect socket #(127 0 0 1) port)
    (unwind-protect
         (let ((stream (sb-bsd-sockets:socket-make-stream socket :input t :output t
                                                                 :element-type '(unsigned-byte 8))))
           (let ((octets (sb-ext:string-to-octets
                          (format nil "(:emacs-rex (slynk:interactive-eval ~s) \"CL-USER\" t 1)" code)
                          :external-format :utf-8)))
             (write-sequence (map 'vector #'char-code (format nil "~6,'0x" (length octets))) stream)
             (write-sequence octets stream)
             (finish-output stream))
           (loop for header = (make-array 6 :element-type '(unsigned-byte 8))
                 do (read-sequence header stream)
                 do (let ((body (make-array (parse-integer (map 'string #'code-char header) :radix 16)
                                            :element-type '(unsigned-byte 8))))
                      (read-sequence body stream)
                      (let ((text (sb-ext:octets-to-string body :external-format :utf-8)))
                        (when (uiop:string-prefix-p "(:return" text)
                          (return text))))))
      (sb-bsd-sockets:socket-close socket))))

(defun check-slynk-double-close (port)
  "Check through Slynk on PORT that closing a channel a second time, as Slynk does on a graceful
Sly disconnect, is a no-op rather than an error."
  (assert (search "(:ok \":CLOSED-TWICE"
                  (slynk-eval port "(let ((c (make-instance 'slynk::channel :name \"probe\"))) (slynk::close-channel c) (handler-case (progn (slynk::close-channel c :force t) :closed-twice) (error () :second-close-failed)))"))))

(defun check-slynk (binary root)
  "Check that BINARY with --state-dir writes a Slynk port file, that Slynk evaluates in the same
image as the NDJSON protocol, and that a second close of a Slynk channel is harmless."
  (let* ((state (namestring (ensure-directories-exist (merge-pathnames "state/" root))))
         (proc (start-worker binary root "--state-dir" state)))
    (unwind-protect
         (progn
           (assert (string= "ready" (gethash "type" (read-json proc))))
           (let ((port (parse-integer (uiop:read-file-string (merge-pathnames "slynk-port" state)))))
             (assert (gethash "ok" (eval-code proc 1 "(defparameter *probe* 41)")))
             (assert (search "(:ok \"42 " (slynk-eval port "(1+ cl-ag-user::*probe*)")))
             (assert (search ":ok" (slynk-eval port "(defparameter cl-ag-user::*from-sly* 7)")))
             (assert (equal '("7") (gethash "values" (eval-code proc 2 "*from-sly*"))))
             (check-slynk-double-close port))
           (assert (equal '("T") (gethash "values"
                                          (eval-code proc 3 "(every (lambda (m) (member m *modules* :test #'string=)) '(\"SLYNK/ARGLISTS\" \"SLYNK/FANCY-INSPECTOR\" \"SLYNK/PACKAGE-FU\" \"SLYNK/MREPL\" \"SLYNK/TRACE-DIALOG\" \"SLYNK/STICKERS\" \"SLYNK/INDENTATION\"))"))))
           (send-json proc '(("id" . 4) ("op" . "quit")))
           (assert (string= "bye" (gethash "type" (read-json proc)))))
      (ignore-errors (uiop:terminate-process proc)))))

(defun check-dump (binary root)
  "Check that a dump op stops the running evaluation and saves the image as an executable that
starts as the worker with its definitions, REPL package and values, contexts and Slynk, and
that a dump which cannot be saved is reported before the image exits."
  (let ((proc (start-worker binary root)))
    (unwind-protect
         (progn
           (assert (string= "ready" (gethash "type" (read-json proc))))
           (send-json proc `(("id" . 1) ("op" . "dump")
                             ("path" . ,(format nil "~aabsent/image.dump" (namestring root)))))
           (assert (plusp (length (gethash "error" (read-frame-of-type proc "dump")))))
           (assert (= 1 (uiop:wait-process proc))))
      (ignore-errors (uiop:terminate-process proc))))
  (let* ((state (namestring (ensure-directories-exist (merge-pathnames "state/" root))))
         (corpus (namestring (ensure-directories-exist (merge-pathnames "corpus/" root))))
         (port-file (merge-pathnames "slynk-port" state))
         (dump (format nil "~aimage.dump" state))
         (proc (start-worker binary root "--state-dir" state)))
    (dotimes (i 20)
      (write-text (format nil "~af~2,'0d.txt" corpus i) (format nil "needle-~d~%" i)))
    (unwind-protect
         (progn
           (assert (string= "ready" (gethash "type" (read-json proc))))
           ;; Start the lparallel worker kernel before dumping; SAVE-IMAGE must end it cleanly.
           (assert (gethash "ok" (eval-code proc 11 (format nil "(cl-ag-fs:grep \"needle-19\" ~s)" corpus))))
           (assert (gethash "ok" (eval-code proc 1 "(defparameter *kept* 41) (in-package :cl-user) (values 7 8)")))
           (send-json proc '(("id" . 2) ("op" . "set-context") ("session" . "s1")
                             ("context" . "((:ROLE :USER :CONTENT \"kept\"))")))
           (assert (eql 2 (gethash "id" (read-frame-of-type proc "context"))))
           (send-json proc '(("id" . 3) ("op" . "eval") ("code" . "(loop (sleep 0.05))")))
           (delete-file port-file)
           (send-json proc `(("id" . 4) ("op" . "dump") ("path" . ,dump)))
           (assert (zerop (uiop:wait-process proc)))
           (assert (probe-file dump)))
      (ignore-errors (uiop:terminate-process proc))))
  (let* ((state (namestring (merge-pathnames "state/" root)))
         (corpus (namestring (merge-pathnames "corpus/" root)))
         (proc (start-worker (format nil "~aimage.dump" state) root "--state-dir" state)))
    (unwind-protect
         (progn
           (let ((ready (read-json proc)))
             (assert (string= "ready" (gethash "type" ready)))
             (assert (string= "COMMON-LISP-USER" (gethash "package" ready))))
           (assert (equal '("(41 7 (7 8))")
                          (gethash "values" (eval-code proc 1 "(list cl-ag-user::*kept* * /)"))))
           (let ((res (eval-code proc 11 (format nil "(cl-ag-fs:grep \"needle-19\" ~s)" corpus))))
             (assert (gethash "ok" res))
             (assert (search "f19.txt:1:needle-19" (first (gethash "values" res)))))
           (send-json proc '(("id" . 2) ("op" . "get-context") ("session" . "s1")))
           (assert (search "kept" (gethash "context" (read-frame-of-type proc "context"))))
           (let ((port (parse-integer (uiop:read-file-string (merge-pathnames "slynk-port" state)))))
             (assert (search "(:ok \"42 " (slynk-eval port "(1+ cl-ag-user::*kept*)"))))
           (send-json proc '(("id" . 3) ("op" . "quit")))
           (assert (string= "bye" (gethash "type" (read-json proc)))))
      (ignore-errors (uiop:terminate-process proc)))))

(let* ((argv (uiop:command-line-arguments))
       (binary (or (first (last argv))
                   (error "Usage: ciel --no-userinit tests/cl-ag-worker.lisp /path/to/cl-ag"))))
  (with-scratch-directory (root)
    (run-tests binary root))
  (with-scratch-directory (root)
    (check-slynk binary root))
  (with-scratch-directory (root)
    (check-dump binary root))
  (format t "PASS: cl-ag --worker protocol, helper, protected-path, interrupt, truncation, usage, structured-tool, context, controller-call, Slynk and dump regression checks.~%"))
