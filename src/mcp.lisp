;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *mcp-manager* nil
  "Active MCP-MANAGER instance holding configured MCP servers.")

(defstruct (mcp-server (:conc-name mcp-server-))
  "Configuration and live session state for one Streamable HTTP MCP server."
  (name "" :type string)
  (url "" :type string)
  (description "" :type string)
  (token-variable nil)
  (session-id nil)
  (initialized-p nil)
  (tools nil :type list))

(defclass mcp-manager ()
  ((servers :initarg :servers :initform (make-hash-table :test #'equal) :reader mcp-servers)
   (next-id :initform 1 :accessor mcp-next-id)
   (lock :initform (bt:make-lock "cl-ag-mcp") :reader mcp-lock))
  (:documentation "Pure-CL Streamable HTTP JSON-RPC 2.0 client managing lazy MCP servers."))

(defun find-mcp-config-path ()
  "Return the first existing mcp.json path under CL_AG_MCP_PATH or ~/.config/cl-ag."
  (let* ((home (or (posix:getenv "HOME") ""))
         (candidates (list (posix:getenv "CL_AG_MCP_PATH")
                           (format nil "~a/.config/cl-ag/mcp.json" home))))
    (find-if (lambda (p) (and p (plusp (length p)) (probe-file p))) candidates)))

(defun load-mcp-config (&optional path)
  "Load an MCP-MANAGER from JSON config PATH (or default mcp.json location)."
  (let ((manager (make-instance 'mcp-manager))
        (file (or path (find-mcp-config-path))))
    (when (and file (probe-file file))
      (let* ((data (json:parse (uiop:read-file-string file)))
             (servers (and (hash-table-p data) (gethash "mcpServers" data))))
        (when (hash-table-p servers)
          (maphash (lambda (name entry)
                     (let ((url (and (hash-table-p entry) (gethash "url" entry))))
                       (when (and (stringp url) (plusp (length url)))
                         (setf (gethash name (mcp-servers manager))
                               (make-mcp-server
                                :name name
                                :url url
                                :description (or (gethash "description" entry) "")
                                :token-variable (gethash "tokenVariable" entry))))))
                   servers))))
    manager))

(defun extract-header-ci (headers target)
  "Look up HTTP header TARGET case-insensitively in alist or hash-table HEADERS."
  (cond
    ((hash-table-p headers)
     (maphash (lambda (k v)
                (when (string-equal (princ-to-string k) target)
                  (return-from extract-header-ci v)))
              headers)
     nil)
    ((listp headers)
     (cdr (assoc target headers :test (lambda (a b) (string-equal a (princ-to-string b))))))
    (t nil)))

(defun parse-mcp-http-body (body)
  "Extract the JSON-RPC response hash table from plain JSON or SSE BODY text."
  (let ((trimmed (string-trim '(#\Space #\Tab #\Newline #\Return) (or body ""))))
    (cond
      ((zerop (length trimmed)) nil)
      ((char= (char trimmed 0) #\{) (json:parse trimmed))
      (t
       (let ((last-json nil))
         (with-input-from-string (in trimmed)
           (read-sse-events in (lambda (kind data)
                                 (declare (ignore kind))
                                 (handler-case
                                     (let ((obj (json:parse data)))
                                       (when (hash-table-p obj)
                                         (setf last-json obj)))
                                   (error () nil)))))
         last-json)))))

(defun mcp-error-status (condition)
  "Return the integer HTTP status from Dexador CONDITION, or NIL."
  (let ((status (ignore-errors (uiop:symbol-call '#:dexador '#:response-status condition))))
    (when (integerp status) status)))

(defun mcp-bearer-token (url)
  "Return the gateway key for an MCP server at URL only when URL's host is the gateway host,
so the key never reaches any other server; otherwise NIL."
  (let ((gateway-host (and *gateway-base-url* (uri:uri-host (uri:uri *gateway-base-url*))))
        (host (uri:uri-host (uri:uri url))))
    (when (and gateway-host host (string-equal gateway-host host))
      (uiop:getenvp *gateway-key-variable*))))

(defun mcp-server-bearer-token (server)
  "Return the value of SERVER's TOKEN-VARIABLE when it has one, so that token goes to SERVER
alone; otherwise the gateway key as MCP-BEARER-TOKEN allows it."
  (let ((variable (mcp-server-token-variable server)))
    (if variable
        (uiop:getenvp variable)
        (mcp-bearer-token (mcp-server-url server)))))

(defun mcp-token-variables ()
  "Return the TOKEN-VARIABLE names of the servers in *MCP-MANAGER*, or in the MCP configuration
when no manager is loaded."
  (loop for server being the hash-values of (mcp-servers (or *mcp-manager* (load-mcp-config)))
        when (mcp-server-token-variable server) collect it))

(defun mcp-rpc (manager server method &key params notification (allow-reinit t))
  "Send one Streamable HTTP JSON-RPC 2.0 request or notification to MCP SERVER.
Automatically re-initializes and retries once on HTTP 404 when a session id has expired."
  (let* ((parsed-uri (uri:uri (mcp-server-url server)))
         (scheme (string-downcase (or (uri:uri-scheme parsed-uri) "")))
         (host (uri:uri-host parsed-uri)))
    (unless (fs:internal-host-p host)
      (error 'policy-denied
             :format-control "MCP server ~a host ~a is not an approved internal host."
             :format-arguments (list (mcp-server-name server) host)))
    (unless (or (string= scheme "https")
                (and (string= scheme "http") (fs:loopback-host-p host)))
      (error 'policy-denied
             :format-control "MCP server ~a must use HTTPS for non-loopback host ~a."
             :format-arguments (list (mcp-server-name server) host))))
  (let* ((had-session-p (not (null (mcp-server-session-id server))))
         (req-id (unless notification
                   (bt:with-lock-held ((mcp-lock manager))
                     (prog1 (mcp-next-id manager)
                       (incf (mcp-next-id manager))))))
         (payload (if notification
                      (json-object "jsonrpc" "2.0" "method" method
                                   "params" (or params (json-object)))
                      (json-object "jsonrpc" "2.0" "id" req-id "method" method
                                   "params" (or params (json-object)))))
         (headers (append (list (cons "Accept" "application/json, text/event-stream"))
                          (when (mcp-server-session-id server)
                            (list (cons "Mcp-Session-Id" (mcp-server-session-id server)))))))
    (flet ((reinit-and-retry ()
             "Clear expired MCP session state, re-initialize SERVER, and retry METHOD once."
             (setf (mcp-server-session-id server) nil
                   (mcp-server-initialized-p server) nil)
             (ensure-mcp-initialized manager server)
             (mcp-rpc manager server method
                      :params params :notification notification :allow-reinit nil)))
      (handler-case
          (multiple-value-bind (body status resp-headers)
              (http-post-json (mcp-server-url server) payload
                              :headers headers
                              :bearer-token (mcp-server-bearer-token server)
                              :read-timeout 60)
            (let ((sid (extract-header-ci resp-headers "mcp-session-id")))
              (when (and sid (plusp (length sid)))
                (setf (mcp-server-session-id server) sid)))
            (when (and (eql status 404) allow-reinit had-session-p
                       (not (string= method "initialize")))
              (return-from mcp-rpc (reinit-and-retry)))
            (when (and (integerp status) (>= status 400))
              (error 'cl-ag-error
                     :format-control "MCP ~a (~a) HTTP ~d: ~a"
                     :format-arguments (list (mcp-server-name server) method status body)))
            (unless notification
              (let ((resp (parse-mcp-http-body body)))
                (unless (hash-table-p resp)
                  (error 'cl-ag-error
                         :format-control "MCP ~a returned invalid JSON-RPC response."
                         :format-arguments (list (mcp-server-name server))))
                (when (gethash "error" resp)
                  (error 'cl-ag-error
                         :format-control "MCP ~a error: ~a"
                         :format-arguments (list (mcp-server-name server)
                                                 (or (json-get resp "error" "message")
                                                     (json:stringify (gethash "error" resp))))))
                (gethash "result" resp))))
        (error (condition)
          (if (and (eql (mcp-error-status condition) 404)
                   allow-reinit
                   had-session-p
                   (not (string= method "initialize")))
              (reinit-and-retry)
              (error condition)))))))

(defun ensure-mcp-initialized (manager server)
  "Lazily initialize MCP SERVER and cache its tools list."
  (unless (mcp-server-initialized-p server)
    (mcp-rpc manager server "initialize"
             :params (json-object "protocolVersion" "2025-03-26"
                                  "capabilities" (json-object)
                                  "clientInfo" (json-object "name" "cl-ag" "version" "0.1.0"))
             :allow-reinit nil)
    (ignore-errors (mcp-rpc manager server "notifications/initialized"
                            :notification t :allow-reinit nil))
    (let* ((listed (mcp-rpc manager server "tools/list"
                            :params (json-object) :allow-reinit nil))
           (tools (and (hash-table-p listed) (gethash "tools" listed))))
      (setf (mcp-server-tools server)
            (if (vectorp tools) (coerce tools 'list) nil)
            (mcp-server-initialized-p server) t)))
  server)

(defun mcp-list-servers (manager)
  "Return a sorted list of (NAME DESCRIPTION) pairs configured in MANAGER."
  (let ((rows nil))
    (maphash (lambda (name server)
               (push (list name (mcp-server-description server)) rows))
             (mcp-servers manager))
    (sort rows #'string< :key #'first)))

(defun mcp-search-tools (manager query &key server-name (limit 15))
  "Search MCP tools matching case-insensitive QUERY across SERVER-NAME or all servers."
  (let ((needle (string-downcase (or query "")))
        (targets (if server-name
                     (let ((srv (gethash server-name (mcp-servers manager))))
                       (unless srv
                         (error 'cl-ag-error
                                :format-control "Unknown MCP server: ~a."
                                :format-arguments (list server-name)))
                       (list srv))
                     (loop for srv being the hash-values of (mcp-servers manager) collect srv)))
        (hits nil))
    (dolist (server targets)
      (let ((ready (if server-name
                       (ensure-mcp-initialized manager server)
                       (handler-case (ensure-mcp-initialized manager server)
                         (error () nil)))))
        (when ready
          (dolist (tool (mcp-server-tools server))
            (let* ((tname (or (gethash "name" tool) ""))
                   (desc (or (gethash "description" tool) ""))
                   (haystack (string-downcase (format nil "~a ~a ~a"
                                                      (mcp-server-name server) tname desc))))
              (when (or (zerop (length needle)) (search needle haystack))
                (push (list :server (mcp-server-name server)
                            :name tname
                            :description desc
                            :input-schema (gethash "inputSchema" tool))
                      hits)))))))
    (let ((ordered (nreverse hits)))
      (if (> (length ordered) limit)
          (subseq ordered 0 limit)
          ordered))))

(defun mcp-call-tool (manager server-name tool-name arguments)
  "Invoke TOOL-NAME on MCP SERVER-NAME with hash-table ARGUMENTS."
  (let ((server (gethash server-name (mcp-servers manager))))
    (unless server
      (error 'cl-ag-error
             :format-control "Unknown MCP server: ~a."
             :format-arguments (list server-name)))
    (ensure-mcp-initialized manager server)
    (mcp-rpc manager server "tools/call"
             :params (json-object "name" tool-name
                                  "arguments" (or arguments (json-object))))))
