;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *llm-backend* nil
  "Active CLOS LLM backend instance used by INVOKE.")

(defstruct (tool-call-item (:conc-name tool-call-))
  "One tool invocation requested by an LLM turn."
  (id "" :type string)
  (name "" :type string)
  (arguments-json "{}" :type string)
  (arguments nil))

(defstruct (llm-response (:conc-name llm-response-))
  "Normalized response from one LLM completion turn."
  (text "" :type string)
  (reasoning "" :type string)
  (tool-calls nil :type list)
  (input-tokens 0 :type integer)
  (output-tokens 0 :type integer)
  (thought-tokens 0 :type integer)
  (cached-tokens 0 :type integer)
  (cost-usd 0.0 :type real))

(defclass base-llm ()
  ((model :initarg :model :initform *default-model* :accessor llm-model)
   (max-retries :initarg :max-retries :initform 2 :reader llm-max-retries))
  (:documentation "Abstract CLOS base class for LLM backends."))

(defclass responses-llm (base-llm)
  ((key-variable :initarg :key-variable :initform "OPENAI_API_KEY" :reader llm-key-variable)
   (base-url :initarg :base-url :initform nil :reader llm-base-url)
   (reasoning-effort :initarg :reasoning-effort :initform nil :accessor llm-reasoning-effort)
   (prompt-cache-key :initarg :prompt-cache-key :initform nil :accessor llm-prompt-cache-key)
   (read-timeout :initarg :read-timeout :initform 300 :reader llm-read-timeout))
  (:documentation "OpenAI Responses API streaming backend for direct and gateway requests."))

(defclass anthropic-messages-llm (base-llm)
  ((base-url :initarg :base-url :initform nil :reader llm-base-url)
   (key-variable :initarg :key-variable :initform "ANTHROPIC_API_KEY" :reader llm-key-variable)
   (reasoning-effort :initarg :reasoning-effort :initform nil :accessor llm-reasoning-effort)
   (read-timeout :initarg :read-timeout :initform 300 :reader llm-read-timeout))
  (:documentation "Anthropic Messages API streaming backend (direct Anthropic or GPA /v1/messages) with ephemeral prompt caching."))

(defun provider-key-variable (provider)
  "Return the credential variable for PROVIDER."
  (cond ((equal provider "openai") "OPENAI_API_KEY")
        ((equal provider "anthropic") "ANTHROPIC_API_KEY")
        (t *gateway-key-variable*)))

(defun provider-base-url (provider)
  "Return the API root for PROVIDER."
  (cond ((equal provider "openai") "https://api.openai.com/v1")
        ((equal provider "anthropic") "https://api.anthropic.com/v1")
        (t *gateway-base-url*)))

(defclass mock-llm (base-llm)
  ((handler :initarg :handler :reader mock-llm-handler))
  (:documentation "Deterministic offline LLM backend invoking HANDLER for testing."))

(defgeneric llm-complete (backend messages &key system tools on-text-delta on-thought-delta)
  (:documentation "Run one completion request on BACKEND and return an LLM-RESPONSE struct."))

(defun image-to-input-item (image)
  "Convert internal IMAGE plist (:mime-type :data) into a Responses API input_image object."
  (json-object "type" "input_image"
               "image_url" (format nil "data:~a;base64,~a"
                                   (getf image :mime-type)
                                   (getf image :data))))

(defun message-to-responses-items (message &optional (call-id #'identity))
  "Convert internal conversation MESSAGE plist into one or more Responses API input items,
sending each tool call ID through CALL-ID."
  (let ((role (getf message :role)))
    (cond
      ((eq role :summary)
       (list (json-object "role" "user" "content" (or (getf message :content) ""))))
      ((eq role :user)
       (let ((content (getf message :content))
             (images (getf message :images)))
         (list
          (json-object
           "role" "user"
           "content"
           (if images
               (coerce
                (cons (json-object "type" "input_text" "text" (or content ""))
                      (mapcar #'image-to-input-item images))
                'vector)
               (or content ""))))))
      ((eq role :assistant)
       (let ((items nil)
             (text (getf message :content))
             (calls (getf message :tool-calls)))
         (when (and text (plusp (length text)))
           (push (json-object "role" "assistant" "content" text) items))
         (dolist (call calls)
           (push (json-object "type" "function_call"
                              "call_id" (funcall call-id (tool-call-id call))
                              "name" (tool-call-name call)
                              "arguments" (tool-call-arguments-json call))
                 items))
         (nreverse items)))
      ((eq role :tool-result)
       (let ((call-id (funcall call-id (getf message :tool-call-id)))
             (text (or (getf message :content) ""))
             (images (getf message :images)))
         (if images
             (list (json-object "type" "function_call_output"
                                "call_id" call-id
                                "output" text)
                   (json-object
                    "role" "user"
                    "content"
                    (coerce
                     (cons (json-object "type" "input_text"
                                        "text" (format nil "Image returned by tool call ~a:" call-id))
                           (mapcar #'image-to-input-item images))
                     'vector)))
             (list (json-object "type" "function_call_output"
                                "call_id" call-id
                                "output" text)))))
      (t nil))))

(defun responses-call-id-limit (model)
  "Return the longest call_id MODEL's Responses API accepts, or NIL when it sets no limit.
Only GPT models are known to limit it; Gemini needs its signed IDs back unchanged."
  (when (uiop:string-prefix-p "gpt-" model) 64))

(defun call-id-projection (messages limit)
  "Return a function mapping each tool call ID in MESSAGES longer than LIMIT to a distinct ID of
LIMIT characters, call_ and SHA-256 hexadecimal digits, and every other ID to itself."
  (let ((ids (loop for message in messages
                   append (if (eq (getf message :role) :tool-result)
                              (list (getf message :tool-call-id))
                              (mapcar #'tool-call-id (getf message :tool-calls)))))
        (taken (make-hash-table :test #'equal))
        (projected (make-hash-table :test #'equal)))
    (dolist (id ids)
      (when (<= 1 (length id) limit)
        (setf (gethash id taken) t)))
    (dolist (id ids)
      (when (and (< limit (length id)) (not (gethash id projected)))
        (setf (gethash id projected)
              (loop for counter from 0
                    for candidate = (format nil "call_~a"
                                            (subseq (sha256-hex (if (zerop counter)
                                                                    id
                                                                    (format nil "~a~d" id counter)))
                                                    0 (- limit 5)))
                    unless (gethash candidate taken)
                      return (setf (gethash candidate taken) candidate)))))
    (lambda (id) (gethash id projected id))))

(defun messages-to-responses-input (messages call-id)
  "Return the Responses input items for MESSAGES, sending tool call IDs through CALL-ID. The
function_call_output items of consecutive tool results stay together, and the images those
results returned follow them, since Gemini rejects a batch of function responses split by a
user message."
  (let ((items nil)
        (images nil))
    (dolist (message messages)
      (let ((converted (message-to-responses-items message call-id)))
        (if (eq (getf message :role) :tool-result)
            (setf items (cons (first converted) items)
                  images (revappend (rest converted) images))
            (setf items (revappend converted (append images items))
                  images nil))))
    (nreverse (append images items))))

(defun build-responses-payload (backend messages system tools &key (stream t))
  "Construct the JSON payload for OpenAI Responses API from MESSAGES, SYSTEM, and TOOLS,
projecting tool call IDs into the destination model's limit without changing MESSAGES."
  (let* ((limit (responses-call-id-limit (llm-model backend)))
         (call-id (if limit (call-id-projection messages limit) #'identity))
         (input (messages-to-responses-input messages call-id))
         (payload (json-object
                  "model" (llm-model backend)
                  "input" (coerce input 'vector)
                  "stream" (if stream t nil))))
    (when (and system (plusp (length system)))
      (setf (gethash "instructions" payload) system))
    (when tools
      (setf (gethash "tools" payload)
            (coerce (loop for tool in tools
                          collect (json-object
                                   "type" "function"
                                   "name" (getf tool :name)
                                   "description" (getf tool :description)
                                   "parameters" (getf tool :parameters)))
                    'vector)))
    (when (and (typep backend 'responses-llm)
               (equal (llm-key-variable backend) "OPENAI_API_KEY")
               (chatgpt-credential))
      (setf (gethash "store" payload) nil))
    (when (and tools (typep backend 'responses-llm)
               (equal (llm-key-variable backend) "OPENAI_API_KEY"))
      (loop for tool across (gethash "tools" payload)
            do (setf (gethash "strict" tool) nil)))
    (when (typep backend 'responses-llm)
      (let ((effort (llm-reasoning-effort backend))
            (cache-key (llm-prompt-cache-key backend)))
        (when (and (stringp effort)
                   (plusp (length effort))
                   (not (member effort '("off" "default") :test #'string-equal)))
          (setf (gethash "reasoning" payload)
                (json-object "effort" (string-downcase effort))))
        (when (and (stringp cache-key) (plusp (length cache-key)))
          (setf (gethash "prompt_cache_key" payload) cache-key))))
    payload))

(defun parse-tool-arguments-safe (raw-json)
  "Parse RAW-JSON tool arguments into a hash table, defaulting to an empty table on blank input."
  (let ((trimmed (string-trim '(#\Space #\Tab #\Newline #\Return) (or raw-json ""))))
    (if (zerop (length trimmed))
        (make-hash-table :test #'equal)
        (handler-case (let ((parsed (json:parse trimmed)))
                        (if (hash-table-p parsed) parsed (json-object "_raw" parsed)))
          (error () (json-object "_raw" trimmed))))))

(defun parse-non-streaming-responses-body (body)
  "Parse a complete JSON Responses API BODY string into an LLM-RESPONSE struct."
  (let* ((data (json:parse body))
         (text-out (make-string-output-stream))
         (reason-out (make-string-output-stream))
         (calls nil)
         (output (gethash "output" data))
         (usage (gethash "usage" data)))
    (when (vectorp output)
      (loop for item across output
            for kind = (gethash "type" item)
            do (cond
                 ((string= kind "message")
                  (let ((parts (gethash "content" item)))
                    (when (vectorp parts)
                      (loop for part across parts
                            when (member (gethash "type" part) '("output_text" "text") :test #'equal)
                              do (write-string (or (gethash "text" part) "") text-out)))))
                 ((string= kind "reasoning")
                  (let ((summary (gethash "summary" item)))
                    (when (vectorp summary)
                      (loop for part across summary
                            when (stringp (gethash "text" part))
                              do (write-string (gethash "text" part) reason-out)))))
                 ((string= kind "function_call")
                  (let ((args-json (or (gethash "arguments" item) "{}")))
                    (push (make-tool-call-item
                           :id (or (gethash "call_id" item) (gethash "id" item) "")
                           :name (or (gethash "name" item) "")
                           :arguments-json args-json
                           :arguments (parse-tool-arguments-safe args-json))
                          calls))))))
    (let ((text (get-output-stream-string text-out)))
      (when (and (zerop (length text)) (stringp (gethash "output_text" data)))
        (setf text (gethash "output_text" data)))
      (make-llm-response
       :text text
       :reasoning (get-output-stream-string reason-out)
       :tool-calls (nreverse calls)
       :input-tokens (or (and (hash-table-p usage) (gethash "input_tokens" usage)) 0)
       :output-tokens (or (and (hash-table-p usage) (gethash "output_tokens" usage)) 0)
       :thought-tokens (or (json-get usage "output_tokens_details" "reasoning_tokens") 0)
       :cached-tokens (or (json-get usage "input_tokens_details" "cached_tokens") 0)
       :cost-usd (or (and (hash-table-p usage)
                          (realp (gethash "cost" usage))
                          (coerce (gethash "cost" usage) 'double-float))
                     0.0d0)))))

(defun parse-responses-sse-stream (stream &key on-text-delta on-thought-delta)
  "Consume an OpenAI Responses API SSE STREAM and return an LLM-RESPONSE struct."
  (let ((text-out (make-string-output-stream))
        (reason-out (make-string-output-stream))
        (calls-by-item (make-hash-table :test #'equal))
        (call-order nil)
        (input-tokens 0)
        (output-tokens 0)
        (thought-tokens 0)
        (cached-tokens 0)
        (cost-usd 0.0d0))
    (read-sse-events
     stream
     (lambda (event-kind raw-data)
       (let* ((data (handler-case (json:parse raw-data) (error () nil)))
              (type (or (and (hash-table-p data) (gethash "type" data)) event-kind)))
         (when (hash-table-p data)
           (cond
             ((string= type "response.output_text.delta")
              (let ((delta (or (gethash "delta" data) "")))
                (when (plusp (length delta))
                  (write-string delta text-out)
                  (when on-text-delta (funcall on-text-delta delta)))))
             ((member type '("response.reasoning_summary_text.delta" "response.reasoning.delta")
                      :test #'equal)
              (let ((delta (or (gethash "delta" data) "")))
                (when (plusp (length delta))
                  (write-string delta reason-out)
                  (when on-thought-delta (funcall on-thought-delta delta)))))
             ((string= type "response.output_item.added")
              (let ((item (gethash "item" data)))
                (when (and (hash-table-p item) (equal (gethash "type" item) "function_call"))
                  (let* ((item-id (or (gethash "id" item) (gethash "call_id" item)
                                      (format nil "call-~d" (length call-order))))
                         (call-id (or (gethash "call_id" item) item-id))
                         (entry (list :id call-id
                                      :name (or (gethash "name" item) "")
                                      :args (make-string-output-stream)
                                      :final-args nil)))
                    (when (stringp (gethash "arguments" item))
                      (write-string (gethash "arguments" item) (getf entry :args)))
                    (setf (gethash item-id calls-by-item) entry)
                    (push item-id call-order)))))
             ((string= type "response.function_call_arguments.delta")
              (let* ((item-id (gethash "item_id" data))
                     (entry (and item-id (gethash item-id calls-by-item)))
                     (delta (or (gethash "delta" data) "")))
                (when entry
                  (write-string delta (getf entry :args)))))
             ((string= type "response.output_item.done")
              (let ((item (gethash "item" data)))
                (when (and (hash-table-p item) (equal (gethash "type" item) "function_call"))
                  (let* ((item-id (or (gethash "id" item) (gethash "call_id" item)))
                         (entry (and item-id (gethash item-id calls-by-item))))
                    (if entry
                        (let ((existing (get-output-stream-string (getf entry :args))))
                          (setf (getf entry :final-args)
                                (if (plusp (length existing))
                                    existing
                                    (or (gethash "arguments" item) "{}"))
                                (gethash item-id calls-by-item) entry))
                        (let ((call-id (or (gethash "call_id" item) item-id "")))
                          (setf (gethash item-id calls-by-item)
                                (list :id call-id
                                      :name (or (gethash "name" item) "")
                                      :final-args (or (gethash "arguments" item) "{}")))
                          (push item-id call-order)))))))
             ((string= type "response.completed")
              (let ((resp (gethash "response" data)))
                (when (hash-table-p resp)
                  (let ((usage (gethash "usage" resp)))
                    (when (hash-table-p usage)
                      (setf input-tokens (or (gethash "input_tokens" usage) input-tokens)
                            output-tokens (or (gethash "output_tokens" usage) output-tokens)
                            thought-tokens (or (json-get usage "output_tokens_details" "reasoning_tokens")
                                               thought-tokens)
                            cached-tokens (or (json-get usage "input_tokens_details" "cached_tokens")
                                              cached-tokens))
                      (when (realp (gethash "cost" usage))
                        (setf cost-usd (coerce (gethash "cost" usage) 'double-float))))))))
             ((member type '("error" "response.failed") :test #'equal)
              (error 'cl-ag-error
                     :format-control "Responses stream error: ~a"
                     :format-arguments (list (or (json-get data "error" "message")
                                                 (json-get data "response" "error" "message")
                                                 raw-data))))))))
     :cancel-check #'cancelled-p)
    (let ((calls
            (loop for item-id in (nreverse call-order)
                  for entry = (gethash item-id calls-by-item)
                  for raw-args = (or (getf entry :final-args)
                                     (and (getf entry :args)
                                          (get-output-stream-string (getf entry :args)))
                                     "{}")
                  collect (make-tool-call-item
                           :id (getf entry :id)
                           :name (getf entry :name)
                           :arguments-json raw-args
                           :arguments (parse-tool-arguments-safe raw-args)))))
      (make-llm-response
       :text (get-output-stream-string text-out)
       :reasoning (get-output-stream-string reason-out)
       :tool-calls calls
       :input-tokens input-tokens
       :output-tokens output-tokens
       :thought-tokens thought-tokens
       :cached-tokens cached-tokens
       :cost-usd cost-usd))))

(defun read-error-body (body)
  "Return error BODY, a string or a stream closed here, when it holds at most 65536 characters,
else NIL."
  (if (streamp body)
      (unwind-protect
           (ignore-errors
            (let* ((buffer (make-string 65537))
                   (end (read-sequence buffer body)))
              (when (<= end 65536) (subseq buffer 0 end))))
        (ignore-errors (close body)))
      (and (stringp body) (<= (length body) 65536) body)))

(defun responses-error-message (status model body)
  "Describe a failed Responses request by STATUS, MODEL and the error code, status/type and
parameter path in error BODY text, adding safe size/limit details. Never repeat BODY itself,
which can quote the request."
  (flet ((safe (value)
           "Return VALUE when it is a short identifier or parameter path, else NIL."
           (and (stringp value) (cl-ppcre:scan "^[A-Za-z0-9_.\\[\\]-]{1,128}$" value) value)))
    (let* ((data (and body (ignore-errors (json:parse body))))
           (raw-code (json-get data "error" "code"))
           (code (or (safe raw-code)
                     (and (integerp raw-code) (/= raw-code status) (princ-to-string raw-code))))
           (err-status (safe (json-get data "error" "status")))
           (err-type (safe (json-get data "error" "type")))
           (message (json-get data "error" "message"))
           (lengths (and (equal code "string_above_max_length") (stringp message)
                         (cl-ppcre:register-groups-bind (allowed actual)
                             ("maximum length (\\d+), but got a string with length (\\d+)" message)
                           (list allowed actual))))
           (detail
             (cond
               (lengths nil)
               ((and (stringp message)
                     (cl-ppcre:scan "(?i)(?:payload|request|entity).*(?:too large|exceeds.*limit|size limit)" message))
                "request payload too large")
               ((and (stringp message)
                     (cl-ppcre:scan "(?i)(?:token|context).*(?:exceed|maximum|limit)|exceeds the maximum number of tokens" message))
                "context or token limit exceeded")
               (t nil))))
      (format nil "Responses HTTP ~d from ~a~@[: ~a~]~@[ at ~a~]~@[ (maximum length ~a)~]~@[ (~a)~]."
              status model (or code err-status err-type)
              (safe (json-get data "error" "param"))
              (when lengths (format nil "~a, got ~a" (first lengths) (second lengths)))
              detail))))

(defmethod llm-complete ((backend responses-llm) messages
                         &key system tools on-text-delta on-thought-delta)
  "Stream one OpenAI Responses API completion with retries.
Retries only transient failures before any text or thought delta has been emitted. An HTTP error
status, returned or signalled by Dexador, is reported by RESPONSES-ERROR-MESSAGE."
  (let* ((base (string-right-trim "/" (or (llm-base-url backend) (provider-base-url "openai"))))
         (url (format nil "~a/responses" base))
         (payload (build-responses-payload backend messages system tools :stream t))
         (attempts (1+ (max 0 (llm-max-retries backend)))))
    (loop for attempt from 1 to attempts
          do (when (cancelled-p)
               (error 'agent-aborted :format-control "LLM request cancelled."))
             (let* ((emitted-delta-p nil)
                    (wrapped-text (when on-text-delta
                                    (lambda (delta)
                                      (when (and (stringp delta) (plusp (length delta)))
                                        (setf emitted-delta-p t))
                                      (funcall on-text-delta delta))))
                    (wrapped-thought (when on-thought-delta
                                       (lambda (delta)
                                         (when (and (stringp delta) (plusp (length delta)))
                                           (setf emitted-delta-p t))
                                         (funcall on-thought-delta delta)))))
               (handler-case
                   (multiple-value-bind (body-or-stream status)
                       (handler-bind ((dex:http-request-failed #'dex:ignore-and-continue))
                         (http-post-json url payload
                                         :bearer-token (openai-bearer-token (llm-key-variable backend))
                                         :want-stream t
                                         :read-timeout (llm-read-timeout backend)))
                     (when (and (integerp status) (>= status 400))
                       (let ((message (responses-error-message status (llm-model backend)
                                                               (read-error-body body-or-stream))))
                         (if (and (< attempt attempts) (or (= status 429) (>= status 500)))
                             (sleep (* 0.5 attempt))
                             (error 'cl-ag-error :format-control "~a" :format-arguments (list message)))))
                     (when (or (null status) (< status 400))
                       (return
                         (if (streamp body-or-stream)
                             (unwind-protect
                                  (parse-responses-sse-stream body-or-stream
                                                              :on-text-delta wrapped-text
                                                              :on-thought-delta wrapped-thought)
                               (ignore-errors (close body-or-stream)))
                             (let ((resp (parse-non-streaming-responses-body body-or-stream)))
                               (when (and wrapped-text (plusp (length (llm-response-text resp))))
                                 (funcall wrapped-text (llm-response-text resp)))
                               resp)))))
                 (agent-aborted (c) (error c))
                 (cl-ag-error (c) (error c))
                 (error (c)
                   (if (and (< attempt attempts) (not emitted-delta-p))
                       (sleep (* 0.5 attempt))
                       (error c))))))))

(defmethod llm-complete ((backend mock-llm) messages
                         &key system tools on-text-delta on-thought-delta)
  "Invoke MOCK-LLM's deterministic handler and emit optional streaming callbacks."
  (when (cancelled-p)
    (error 'agent-aborted :format-control "Mock LLM request cancelled."))
  (let ((resp (funcall (mock-llm-handler backend) messages
                       :system system :tools tools
                       :on-text-delta on-text-delta
                       :on-thought-delta on-thought-delta)))
    (etypecase resp
      (llm-response
       (when (and on-text-delta (plusp (length (llm-response-text resp))))
         (funcall on-text-delta (llm-response-text resp)))
       resp)
      (string
       (when on-text-delta (funcall on-text-delta resp))
       (make-llm-response :text resp)))))

(defun anthropic-content (message)
  "Encode the text and images of MESSAGE as Anthropic content blocks."
  (let ((text (getf message :content)))
    (append (when (and text (plusp (length text)))
              (list (json-object "type" "text" "text" text)))
            (loop for image in (getf message :images)
                  collect (json-object "type" "image"
                                       "source" (json-object "type" "base64"
                                                             "media_type" (getf image :mime-type)
                                                             "data" (getf image :data)))))))

(defun anthropic-message (message)
  "Encode one conversation MESSAGE, preserving tool IDs across replies and avoiding empty content arrays."
  (let* ((role (getf message :role))
         (blocks (anthropic-content message))
         (content
           (ecase role
             ((:user :summary) (or blocks (list (json-object "type" "text" "text" " "))))
             (:assistant
              (or (append blocks
                          (loop for call in (getf message :tool-calls)
                                collect (json-object "type" "tool_use" "id" (tool-call-id call)
                                                     "name" (tool-call-name call)
                                                     "input" (tool-call-arguments call))))
                  (list (json-object "type" "text" "text" " "))))
             (:tool-result
              (list (json-object "type" "tool_result" "tool_use_id" (getf message :tool-call-id)
                                 "content" (coerce (or blocks (list (json-object "type" "text" "text" " ")))
                                                   'vector)))))))
    (json-object "role" (if (eq role :assistant) "assistant" "user")
                 "content" (coerce content 'vector))))

(defun anthropic-messages-sequence (messages)
  "Encode MESSAGES for Anthropic Messages API, coalescing consecutive same-role messages
(e.g. parallel :tool-result batches) into a single turn as required by Anthropic's alternating-role rule."
  (let ((merged nil))
    (dolist (msg messages)
      (let* ((enc (anthropic-message msg))
             (role (gethash "role" enc))
             (blocks (coerce (gethash "content" enc) 'list)))
        (if (and merged (equal role (gethash "role" (first merged))))
            (let* ((prev (first merged))
                   (prev-blocks (coerce (gethash "content" prev) 'list)))
              (setf (gethash "content" prev) (coerce (append prev-blocks blocks) 'vector)))
            (push enc merged))))
    (coerce (nreverse merged) 'vector)))

(defun anthropic-cache-control ()
  "Return an Anthropic ephemeral prompt-cache breakpoint marker."
  (json-object "type" "ephemeral"))

(defun build-anthropic-payload (model messages &key system tools (max-tokens 16384) (stream nil))
  "Construct an Anthropic Messages API request payload with ephemeral prompt-cache breakpoints
on the system prompt, last tool definition, and trailing non-assistant message."
  (let* ((msg-vec (anthropic-messages-sequence messages))
         (payload (json-object "model" model "max_tokens" max-tokens "messages" msg-vec)))
    (when stream
      (setf (gethash "stream" payload) t))
    (when (and (stringp system) (plusp (length system)))
      (setf (gethash "system" payload)
            (vector (json-object "type" "text" "text" system
                                 "cache_control" (anthropic-cache-control)))))
    (when tools
      (let ((tool-vec (coerce (loop for tool in tools
                                    collect (json-object "name" (getf tool :name)
                                                         "description" (getf tool :description)
                                                         "input_schema" (getf tool :parameters)))
                              'vector)))
        (when (plusp (length tool-vec))
          (setf (gethash "cache_control" (aref tool-vec (1- (length tool-vec))))
                (anthropic-cache-control)))
        (setf (gethash "tools" payload) tool-vec)))
    ;; Place a rolling breakpoint on the last content block of the latest user/tool-result turn
    (loop for idx from (1- (length msg-vec)) downto 0
          for msg = (aref msg-vec idx)
          when (equal (gethash "role" msg) "user")
            do (let ((blocks (gethash "content" msg)))
                 (when (and (vectorp blocks) (plusp (length blocks)))
                   (let ((last-block (aref blocks (1- (length blocks)))))
                     (when (hash-table-p last-block)
                       (setf (gethash "cache_control" last-block) (anthropic-cache-control))))))
               (return))
    payload))

(defun parse-anthropic-response (response)
  "Parse an Anthropic Messages API JSON hash table into an LLM-RESPONSE struct,
accounting for cache_read_input_tokens and cache_creation_input_tokens."
  (let* ((blocks (gethash "content" response))
         (text (with-output-to-string (out)
                 (loop for block across blocks
                       when (equal (gethash "type" block) "text")
                         do (write-string (gethash "text" block) out))))
         (reasoning (with-output-to-string (out)
                      (loop for block across blocks
                            when (equal (gethash "type" block) "thinking")
                              do (write-string (or (gethash "thinking" block) "") out))))
         (uncached-in (or (json-get response "usage" "input_tokens") 0))
         (cache-write (or (json-get response "usage" "cache_creation_input_tokens") 0))
         (cache-read (or (json-get response "usage" "cache_read_input_tokens") 0))
         (total-in (+ uncached-in cache-write cache-read)))
    (when (equal (gethash "stop_reason" response) "max_tokens")
      (error 'cl-ag-error :format-control "Anthropic response reached the output token limit."))
    (make-llm-response
     :text text
     :reasoning reasoning
     :input-tokens total-in
     :cached-tokens cache-read
     :output-tokens (or (json-get response "usage" "output_tokens") 0)
     :tool-calls (loop for block across blocks
                       when (equal (gethash "type" block) "tool_use")
                         collect (make-tool-call-item
                                  :id (gethash "id" block) :name (gethash "name" block)
                                  :arguments (gethash "input" block)
                                  :arguments-json (json:stringify (gethash "input" block)))))))

(defun parse-anthropic-sse-stream (stream &key on-text-delta on-thought-delta)
  "Consume an Anthropic Messages API SSE STREAM and return an LLM-RESPONSE struct."
  (let ((text-out (make-string-output-stream))
        (reason-out (make-string-output-stream))
        (calls-by-idx (make-hash-table :test #'eql))
        (call-order nil)
        (uncached-in 0)
        (cache-write 0)
        (cache-read 0)
        (output-tokens 0)
        (stop-reason nil))
    (read-sse-events
     stream
     (lambda (event-kind raw-data)
       (let* ((data (handler-case (json:parse raw-data) (error () nil)))
              (type (or (and (hash-table-p data) (gethash "type" data)) event-kind)))
         (when (hash-table-p data)
           (cond
             ((string= type "message_start")
              (let ((u (json-get data "message" "usage")))
                (when (hash-table-p u)
                  (setf uncached-in (or (gethash "input_tokens" u) uncached-in)
                        cache-write (or (gethash "cache_creation_input_tokens" u) cache-write)
                        cache-read (or (gethash "cache_read_input_tokens" u) cache-read)
                        output-tokens (or (gethash "output_tokens" u) output-tokens)))))
             ((string= type "content_block_start")
              (let ((idx (gethash "index" data))
                    (blk (gethash "content_block" data)))
                (when (and (integerp idx) (hash-table-p blk))
                  (cond
                    ((equal (gethash "type" blk) "tool_use")
                     (setf (gethash idx calls-by-idx)
                           (list :id (or (gethash "id" blk) "")
                                 :name (or (gethash "name" blk) "")
                                 :args-stream (make-string-output-stream)
                                 :initial-input (gethash "input" blk)))
                     (push idx call-order))
                    ((and (equal (gethash "type" blk) "text")
                          (stringp (gethash "text" blk))
                          (plusp (length (gethash "text" blk))))
                     (let ((s (gethash "text" blk)))
                       (write-string s text-out)
                       (when on-text-delta (funcall on-text-delta s))))))))
             ((string= type "content_block_delta")
              (let ((idx (gethash "index" data))
                    (delta (gethash "delta" data)))
                (when (hash-table-p delta)
                  (let ((dtype (gethash "type" delta)))
                    (cond
                      ((equal dtype "text_delta")
                       (let ((s (or (gethash "text" delta) "")))
                         (when (plusp (length s))
                           (write-string s text-out)
                           (when on-text-delta (funcall on-text-delta s)))))
                      ((equal dtype "thinking_delta")
                       (let ((s (or (gethash "thinking" delta) "")))
                         (when (plusp (length s))
                           (write-string s reason-out)
                           (when on-thought-delta (funcall on-thought-delta s)))))
                      ((equal dtype "input_json_delta")
                       (let ((entry (and (integerp idx) (gethash idx calls-by-idx)))
                             (part (or (gethash "partial_json" delta) "")))
                         (when (and entry (plusp (length part)))
                           (write-string part (getf entry :args-stream))))))))))
             ((string= type "message_delta")
              (let ((delta (gethash "delta" data))
                    (u (gethash "usage" data)))
                (when (hash-table-p delta)
                  (let ((sr (gethash "stop_reason" delta)))
                    (when (stringp sr) (setf stop-reason sr))))
                (when (hash-table-p u)
                  (when (integerp (gethash "output_tokens" u))
                    (setf output-tokens (gethash "output_tokens" u)))
                  (when (integerp (gethash "input_tokens" u))
                    (setf uncached-in (gethash "input_tokens" u)))
                  (when (integerp (gethash "cache_creation_input_tokens" u))
                    (setf cache-write (gethash "cache_creation_input_tokens" u)))
                  (when (integerp (gethash "cache_read_input_tokens" u))
                    (setf cache-read (gethash "cache_read_input_tokens" u))))))
             ((string= type "error")
              (error 'cl-ag-error
                     :format-control "Anthropic stream error: ~a"
                     :format-arguments (list (or (json-get data "error" "message") raw-data))))))))
     :cancel-check #'cancelled-p)
    (when (equal stop-reason "max_tokens")
      (error 'cl-ag-error :format-control "Anthropic response reached the output token limit."))
    (let ((calls
            (loop for idx in (nreverse call-order)
                  for entry = (gethash idx calls-by-idx)
                  for streamed = (get-output-stream-string (getf entry :args-stream))
                  for raw-args = (cond
                                   ((plusp (length streamed)) streamed)
                                   ((hash-table-p (getf entry :initial-input))
                                    (json:stringify (getf entry :initial-input)))
                                   (t "{}"))
                  collect (make-tool-call-item
                           :id (getf entry :id)
                           :name (getf entry :name)
                           :arguments-json raw-args
                           :arguments (parse-tool-arguments-safe raw-args)))))
      (make-llm-response
       :text (get-output-stream-string text-out)
       :reasoning (get-output-stream-string reason-out)
       :tool-calls calls
       :input-tokens (+ uncached-in cache-write cache-read)
       :cached-tokens cache-read
       :output-tokens output-tokens))))

(defun anthropic-auth-headers (backend)
  "Return (VALUES BEARER-TOKEN EXTRA-HEADERS) for BACKEND (direct Anthropic or GPA gateway)."
  (let* ((key-var (or (llm-key-variable backend) "ANTHROPIC_API_KEY"))
         (direct-p (string= key-var "ANTHROPIC_API_KEY")))
    (if direct-p
        (let* ((api-key (uiop:getenvp "ANTHROPIC_API_KEY"))
               (token (unless api-key (claude-oauth-token))))
          (values token
                  (list (cons "anthropic-version" "2023-06-01")
                        (if token
                            (cons "anthropic-beta" "oauth-2025-04-20")
                            (cons "x-api-key" (or api-key (required-api-key "ANTHROPIC_API_KEY")))))))
        ;; Gateway (e.g. GPA /v1/messages): authenticate via Bearer $GPA_API_KEY
        (values (required-api-key key-var)
                (list (cons "anthropic-version" "2023-06-01"))))))

(defmethod llm-complete ((backend anthropic-messages-llm) messages
                         &key system tools on-text-delta on-thought-delta)
  "Request an Anthropic completion with ephemeral prompt caching, streaming SSE, retries, and cancel support.
Supports both direct Anthropic (API key / OAuth) and gateway /v1/messages endpoints (e.g. GPA)."
  (let* ((base (string-right-trim "/" (or (llm-base-url backend) (provider-base-url "anthropic"))))
         (url (format nil "~a/messages" base))
         (stream-p (null *http-request-fn*))
         (payload (build-anthropic-payload (llm-model backend) messages
                                           :system system :tools tools :stream stream-p))
         (attempts (1+ (llm-max-retries backend))))
    (multiple-value-bind (bearer headers) (anthropic-auth-headers backend)
      (loop for attempt from 1 to attempts
            do (when (cancelled-p)
                 (error 'agent-aborted :format-control "LLM request cancelled."))
               (let* ((emitted-delta-p nil)
                      (wrapped-text (when on-text-delta
                                      (lambda (delta)
                                        (when (and (stringp delta) (plusp (length delta)))
                                          (setf emitted-delta-p t))
                                        (funcall on-text-delta delta))))
                      (wrapped-thought (when on-thought-delta
                                         (lambda (delta)
                                           (when (and (stringp delta) (plusp (length delta)))
                                             (setf emitted-delta-p t))
                                           (funcall on-thought-delta delta)))))
                 (handler-case
                     (multiple-value-bind (body-or-stream status)
                         (handler-bind ((dex:http-request-failed #'dex:ignore-and-continue))
                           (http-post-json url payload
                                           :bearer-token bearer
                                           :headers headers
                                           :want-stream stream-p
                                           :read-timeout (llm-read-timeout backend)))
                       (when (and (integerp status) (>= status 400))
                         (let* ((raw-err (read-error-body body-or-stream))
                                (err-msg (handler-case
                                             (let ((j (and (stringp raw-err) (json:parse raw-err))))
                                               (and (hash-table-p j) (json-get j "error" "message")))
                                           (error () nil))))
                           (if (and (< attempt attempts) (or (= status 429) (>= status 500)))
                               (sleep (* 0.5 attempt))
                               (error 'cl-ag-error
                                      :format-control "Anthropic HTTP ~d~@[: ~a~]"
                                      :format-arguments (list status (when (and (stringp err-msg)
                                                                                (plusp (length err-msg)))
                                                                       err-msg))))))
                       (when (or (null status) (< status 400))
                         (return
                           (if (streamp body-or-stream)
                               (unwind-protect
                                    (parse-anthropic-sse-stream body-or-stream
                                                                :on-text-delta wrapped-text
                                                                :on-thought-delta wrapped-thought)
                                 (ignore-errors (close body-or-stream)))
                               (let ((resp (parse-anthropic-response (json:parse body-or-stream))))
                                 (when (and wrapped-text (plusp (length (llm-response-text resp))))
                                   (funcall wrapped-text (llm-response-text resp)))
                                 resp)))))
                   (agent-aborted (c) (error c))
                   (cl-ag-error (c) (error c))
                   (error (c)
                     (if (and (< attempt attempts) (not emitted-delta-p))
                         (sleep (* 0.5 attempt))
                         (error c)))))))))
