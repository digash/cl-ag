;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defparameter *mcp-oauth-login-timeout* 300
  "Seconds MCP-OAUTH-LOGIN waits for the browser to reach the callback.")

(defvar *mcp-credentials-lock* (bt:make-recursive-lock "cl-ag-mcp-credentials")
  "Lock serializing reads, refreshes and rewrites of the credentials file.")

(defun mcp-credentials-path ()
  "Return the credentials file path, ~/.config/cl-ag/.credentials.json."
  (format nil "~a/.config/cl-ag/.credentials.json" (or (posix:getenv "HOME") "")))

(defun read-credentials (&optional (path (mcp-credentials-path)))
  "Return the parsed credentials at PATH, or an empty object when it does not exist.
PATH defaults to cl-ag's own credentials file."
  (if (probe-file path)
      (json:parse (uiop:read-file-string path))
      (json-object)))

(defun claude-oauth-token ()
  "Read claudeAiOauth.accessToken from ~/.claude/.credentials.json, or return NIL.
Reread the file on every call without modifying or refreshing it. Malformed or
unreadable credentials signal an error that never includes credential contents."
  (handler-case
      (let* ((data (read-credentials
                    (merge-pathnames ".claude/.credentials.json" (user-homedir-pathname))))
             (token (json-get data "claudeAiOauth" "accessToken")))
        (check-type data hash-table)
        (when token
          (check-type token string)
          (when (plusp (length token)) token)))
    (error ()
      (error 'cl-ag-error
             :format-control "Cannot read Claude OAuth credentials from ~~/.claude/.credentials.json."))))

(defun write-credentials (data)
  "Write DATA as the credentials file: a mode-0600 temporary file in the same directory,
renamed into place."
  (let ((path (mcp-credentials-path)))
    (ensure-directories-exist path)
    (multiple-value-bind (fd tmp) (posix:mkstemp (format nil "~a.XXXXXX" path))
      (with-open-stream (out (sb-sys:make-fd-stream fd :output t :external-format :utf-8))
        (json:stringify data :stream out))
      (posix:rename tmp path))))

(defun mcp-credential-key (server)
  "Return SERVER's key in the mcpOAuth map: its name, a bar and the first 16 hex digits of the
SHA-256 of its URL."
  (format nil "~a|~a" (mcp-server-name server) (subseq (sha256-hex (mcp-server-url server)) 0 16)))

(defun mcp-credential (server)
  "Return SERVER's mcpOAuth entry from the credentials file, or NIL."
  (json-get (read-credentials) "mcpOAuth" (mcp-credential-key server)))

(defun store-mcp-credential (server entry)
  "Store ENTRY as SERVER's mcpOAuth entry, or remove the entry when ENTRY is NIL."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let* ((data (read-credentials))
           (map (or (gethash "mcpOAuth" data)
                    (setf (gethash "mcpOAuth" data) (json-object)))))
      (if entry
          (setf (gethash (mcp-credential-key server) map) entry)
          (remhash (mcp-credential-key server) map))
      (write-credentials data))))

(defun unix-millis ()
  "Return the current time in milliseconds since the Unix epoch."
  (* 1000 (- (get-universal-time) #.(encode-universal-time 0 0 0 1 1 1970 0))))

(defun base64url (octets)
  "Return OCTETS as unpadded base64url text."
  (string-right-trim "." (cl-base64:usb8-array-to-base64-string octets :uri t)))

(defun pkce-challenge (verifier)
  "Return the S256 PKCE code challenge of VERIFIER."
  (base64url (crypto:digest-sequence :sha256 (sb-ext:string-to-octets verifier))))

(defun http-get-json (url)
  "GET URL and return its JSON object, or NIL when the status is not 200."
  (multiple-value-bind (body status) (http-request url :headers '(("Accept" . "application/json")))
    (when (eql status 200)
      (json:parse body))))

(defun well-known-url (url name &optional (with-path t))
  "Return the well-known URL NAME for URL: its origin, /.well-known/NAME, then, when WITH-PATH,
its path (RFC 8414, RFC 9728)."
  (let ((uri (uri:uri url)))
    (format nil "~a://~a/.well-known/~a~a" (uri:uri-scheme uri) (uri:uri-authority uri) name
            (if with-path (string-right-trim "/" (or (uri:uri-path uri) "")) ""))))

(defun resource-metadata-url (challenge)
  "Return the resource_metadata URL in WWW-Authenticate value CHALLENGE, or NIL."
  (when (stringp challenge)
    (re:register-groups-bind (url) ("(?i)resource_metadata=\"?([^\",\\s]+)" challenge)
      url)))

(defun mcp-oauth-resource-metadata (server)
  "Return SERVER's protected resource metadata (RFC 9728), from the resource_metadata URL in the
WWW-Authenticate header of an unauthenticated initialize request, else from the well-known URL
with and then without the server's path."
  (let* ((url (mcp-server-url server))
         (headers (nth-value 2 (http-request
                                url :method :post
                                    :headers '(("Content-Type" . "application/json")
                                               ("Accept" . "application/json, text/event-stream"))
                                    :body (json:stringify
                                           (json-object "jsonrpc" "2.0" "id" 0 "method" "initialize"
                                                        "params" (mcp-initialize-params)))))))
    (or (some #'http-get-json
              (remove-duplicates
               (remove nil (list (resource-metadata-url (extract-header-ci headers "www-authenticate"))
                                 (well-known-url url "oauth-protected-resource")
                                 (well-known-url url "oauth-protected-resource" nil)))
               :test #'equal :from-end t))
        (error 'cl-ag-error :format-control "MCP server ~a publishes no OAuth resource metadata."
                            :format-arguments (list (mcp-server-name server))))))

(defun mcp-oauth-server-metadata (issuer)
  "Return the authorization server metadata (RFC 8414) of ISSUER."
  (or (http-get-json (well-known-url issuer "oauth-authorization-server"))
      (error 'cl-ag-error :format-control "No authorization server metadata for ~a."
                          :format-arguments (list issuer))))

(defun register-oauth-client (metadata redirect-uri)
  "Register cl-ag as a public client with REDIRECT-URI at METADATA's registration endpoint
(RFC 7591) and return its client_id."
  (let ((endpoint (gethash "registration_endpoint" metadata)))
    (unless endpoint
      (error 'cl-ag-error :format-control "The authorization server has no registration endpoint."))
    (multiple-value-bind (body status)
        (http-request endpoint
                      :method :post
                      :headers '(("Content-Type" . "application/json") ("Accept" . "application/json"))
                      :body (json:stringify
                             (json-object "client_name" "cl-ag"
                                          "redirect_uris" (vector redirect-uri)
                                          "grant_types" (vector "authorization_code" "refresh_token")
                                          "response_types" (vector "code")
                                          "token_endpoint_auth_method" "none")))
      (or (and (integerp status) (<= 200 status 299) (json-get (json:parse body) "client_id"))
          (error 'cl-ag-error :format-control "Client registration at ~a failed: HTTP ~a ~a"
                              :format-arguments (list endpoint status body))))))

(defun oauth-token-request (endpoint params)
  "POST alist PARAMS form-encoded to token ENDPOINT and return (VALUES TOKENS STATUS), TOKENS being
the JSON response when it carries an access_token, else NIL."
  (multiple-value-bind (body status)
      (http-request endpoint
                    :method :post
                    :headers '(("Content-Type" . "application/x-www-form-urlencoded")
                               ("Accept" . "application/json"))
                    :body (uri:url-encode-params params))
    (values (when (and (integerp status) (<= 200 status 299))
              (let ((tokens (json:parse body)))
                (when (stringp (json-get tokens "access_token")) tokens)))
            status)))

(defun update-credential-tokens (entry tokens)
  "Set ENTRY's accessToken, refreshToken when TOKENS has one, and expiresAt from expires_in;
return ENTRY."
  (let ((refresh (gethash "refresh_token" tokens))
        (expires-in (gethash "expires_in" tokens)))
    (setf (gethash "accessToken" entry) (gethash "access_token" tokens))
    (when (stringp refresh)
      (setf (gethash "refreshToken" entry) refresh))
    (if (realp expires-in)
        (setf (gethash "expiresAt" entry) (+ (unix-millis) (round (* 1000 expires-in))))
        (remhash "expiresAt" entry))
    entry))

(defun refresh-mcp-credential (server)
  "Refresh SERVER's access token with its stored refresh token and return the new token.
Returns NIL when no refresh token is stored or the refresh fails; a refresh the token endpoint
refuses removes the entry, so the user must log in again."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let* ((entry (mcp-credential server))
           (refresh (and entry (gethash "refreshToken" entry))))
      (when refresh
        (multiple-value-bind (tokens status)
            (oauth-token-request
             (gethash "token_endpoint" (mcp-oauth-server-metadata (gethash "issuer" entry)))
             `(("grant_type" . "refresh_token")
               ("refresh_token" . ,refresh)
               ("client_id" . ,(gethash "clientId" entry))
               ("resource" . ,(mcp-server-url server))))
          (cond (tokens
                 (store-mcp-credential server (update-credential-tokens entry tokens))
                 (gethash "accessToken" entry))
                (t
                 (when (and (integerp status) (<= 400 status 499))
                   (store-mcp-credential server nil))
                 nil)))))))

(defun mcp-oauth-access-token (server)
  "Return SERVER's stored OAuth access token, refreshed first when expiresAt has passed, or NIL
when none is usable."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let* ((entry (mcp-credential server))
           (expires-at (and entry (gethash "expiresAt" entry))))
      (cond ((null entry) nil)
            ((or (not (realp expires-at)) (> expires-at (unix-millis))) (gethash "accessToken" entry))
            (t (refresh-mcp-credential server))))))

(defun mcp-oauth-state (server)
  "Return a short description of SERVER's stored OAuth login."
  (let* ((entry (mcp-credential server))
         (expires-at (and entry (gethash "expiresAt" entry))))
    (cond ((null entry) "not logged in")
          ((or (not (realp expires-at)) (> expires-at (unix-millis))) "logged in")
          ((gethash "refreshToken" entry) "access token expired, refresh token stored")
          (t "access token expired"))))

(defun oauth-callback-page (stream status text)
  "Answer the browser on STREAM with HTTP STATUS and a page saying TEXT, ignoring write errors."
  (let ((body (format nil "<!doctype html><html><body><p>~a</p></body></html>" text))
        (crlf (format nil "~c~c" #\Return #\Newline)))
    (ignore-errors
     (format stream "HTTP/1.1 ~a~aContent-Type: text/html; charset=utf-8~aContent-Length: ~d~aConnection: close~a~a~a"
             status crlf crlf (length body) crlf crlf crlf body)
     (finish-output stream))))

(defun read-callback-target (stream)
  "Read an HTTP request head from STREAM and return its target as a URI, or NIL when the request
is malformed or does not arrive in time."
  (handler-case
      (let ((target (second (uiop:split-string (string-right-trim '(#\Return) (read-line stream))
                                               :separator " "))))
        (loop for line = (read-line stream nil "")
              until (zerop (length (string-right-trim '(#\Return) line))))
        (and target (uri:uri target)))
    (error () nil)))

(defun await-oauth-callback (listener state timeout &key (path "/callback"))
  "Serve the browser on socket LISTENER until it requests PATH, or TIMEOUT seconds pass, and
return the authorization code and the callback's query parameters. Other paths get 404; a wrong
state, an error response or the timeout signal CL-AG-ERROR."
  (let ((deadline (+ (get-universal-time) timeout)))
    (loop
      (let ((remaining (- deadline (get-universal-time))))
        (unless (and (plusp remaining)
                     (sb-sys:wait-until-fd-usable (sb-bsd-sockets:socket-file-descriptor listener)
                                                  :input remaining))
          (error 'cl-ag-error :format-control "No browser callback within ~d seconds."
                              :format-arguments (list timeout))))
      (let* ((client (sb-bsd-sockets:socket-accept listener))
             (stream (sb-bsd-sockets:socket-make-stream client :input t :output t :timeout 10
                                                                :element-type 'character
                                                                :external-format :utf-8
                                                                :buffering :full)))
        (unwind-protect
             (let* ((uri (read-callback-target stream))
                    (params (and uri (uri:uri-query-params uri))))
               (flet ((param (name)
                        "Return query parameter NAME of the callback."
                        (cdr (assoc name params :test #'string=)))
                      (fail (control &rest arguments)
                        "Show the failure page and signal CL-AG-ERROR with CONTROL and ARGUMENTS."
                        (oauth-callback-page stream "400 Bad Request"
                                             "Authentication failed. You can close this tab.")
                        (error 'cl-ag-error :format-control control :format-arguments arguments)))
                 (cond ((null uri))
                       ((not (equal (uri:uri-path uri) path))
                        (oauth-callback-page stream "404 Not Found" "Not found."))
                       ((not (equal (param "state") state))
                        (fail "The callback's state does not match the login's."))
                       ((param "error")
                        (fail "Authorization failed: ~a~@[: ~a~]"
                              (param "error") (param "error_description")))
                       ((null (param "code"))
                        (fail "The callback has no authorization code."))
                       (t
                        (oauth-callback-page stream "200 OK"
                                             "Authentication complete. You can close this tab.")
                        (return (values (param "code") params))))))
          (close stream :abort t))))))

(defun open-in-browser (url)
  "Start xdg-open on URL in the background, with the scrubbed host environment."
  (ignore-errors
   (sb-ext:run-program "xdg-open" (list url) :search t :wait nil :input nil :output nil :error nil
                                             :environment (scrubbed-child-environment))))

(defun mcp-oauth-login (server &key (on-url #'open-in-browser) (timeout *mcp-oauth-login-timeout*))
  "Log in to MCP SERVER with OAuth and store its credential; return T.
Discovers the authorization server, registers cl-ag as a public client, calls ON-URL with the
authorization URL, waits up to TIMEOUT seconds for the browser's callback on 127.0.0.1 and
exchanges the code with its PKCE verifier."
  (let* ((url (mcp-server-url server))
         (resource (mcp-oauth-resource-metadata server))
         (servers (gethash "authorization_servers" resource))
         (scopes (gethash "scopes_supported" resource))
         (issuer (if (and (vectorp servers) (plusp (length servers)))
                     (aref servers 0)
                     (error 'cl-ag-error :format-control "MCP server ~a names no authorization server."
                                         :format-arguments (list (mcp-server-name server)))))
         (metadata (mcp-oauth-server-metadata issuer))
         (listener (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-bind listener #(127 0 0 1) 0)
           (sb-bsd-sockets:socket-listen listener 8)
           (let* ((redirect-uri (format nil "http://localhost:~d/callback"
                                        (nth-value 1 (sb-bsd-sockets:socket-name listener))))
                  (client-id (register-oauth-client metadata redirect-uri))
                  (verifier (base64url (crypto:random-data 32)))
                  (state (base64url (crypto:random-data 32)))
                  (authorize (uri:uri (gethash "authorization_endpoint" metadata))))
             (setf (uri:uri-query-params authorize)
                   (append (uri:uri-query-params authorize)
                           `(("response_type" . "code")
                             ("client_id" . ,client-id)
                             ("redirect_uri" . ,redirect-uri)
                             ("code_challenge" . ,(pkce-challenge verifier))
                             ("code_challenge_method" . "S256")
                             ("state" . ,state)
                             ("resource" . ,url))
                           (when (and (vectorp scopes) (plusp (length scopes)))
                             `(("scope" . ,(format nil "~{~a~^ ~}" (coerce scopes 'list)))))))
             (funcall on-url (uri:render-uri authorize))
             (let ((code (await-oauth-callback listener state timeout)))
               (multiple-value-bind (tokens status)
                   (oauth-token-request (gethash "token_endpoint" metadata)
                                        `(("grant_type" . "authorization_code")
                                          ("code" . ,code)
                                          ("redirect_uri" . ,redirect-uri)
                                          ("client_id" . ,client-id)
                                          ("code_verifier" . ,verifier)
                                          ("resource" . ,url)))
                 (unless tokens
                   (error 'cl-ag-error :format-control "Token exchange failed: HTTP ~a."
                                       :format-arguments (list status)))
                 (store-mcp-credential
                  server
                  (update-credential-tokens
                   (json-object "serverName" (mcp-server-name server)
                                "serverUrl" url
                                "clientId" client-id
                                "issuer" (or (gethash "issuer" metadata) issuer)
                                "redirectUri" redirect-uri)
                   tokens))
                 (setf (mcp-server-session-id server) nil
                       (mcp-server-initialized-p server) nil)
                 t))))
      (sb-bsd-sockets:socket-close listener))))

(defparameter *chatgpt-authorize-url* "https://auth.openai.com/api/accounts/authorize"
  "Authorization endpoint of OpenAI's Sign in with ChatGPT for agents.")

(defparameter *chatgpt-token-url* "https://auth.openai.com/api/accounts/oauth/token"
  "Token endpoint of OpenAI's Sign in with ChatGPT for agents.")

(defparameter *chatgpt-resource* "https://api.openai.com/v1"
  "API the ChatGPT access token is issued for.")

(defparameter *chatgpt-callback-port* 1455
  "Port of the 127.0.0.1 callback OpenAI redirects the browser to.")

(defparameter *chatgpt-redirect-uri* "http://127.0.0.1:1455/auth/callback"
  "Redirect URI of the ChatGPT login.")

(defparameter *chatgpt-direct-scope* "chatgpt.tokens.use.direct"
  "Scope that lets the access token call the OpenAI API on the ChatGPT plan.")

(defparameter *chatgpt-scope*
  "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
  "Scopes the ChatGPT login requests.")

(defparameter *chatgpt-expiry-margin-ms* (* 3 60 1000)
  "Milliseconds before expiresAt at which the ChatGPT access token is refreshed, so no request
starts with a token about to expire.")

(defun chatgpt-credential ()
  "Return the stored openaiChatGPT entry, or NIL."
  (json-get (read-credentials) "openaiChatGPT"))

(defun store-chatgpt-credential (entry)
  "Store ENTRY as the openaiChatGPT entry, or remove it when ENTRY is NIL."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let ((data (read-credentials)))
      (if entry
          (setf (gethash "openaiChatGPT" data) entry)
          (remhash "openaiChatGPT" data))
      (write-credentials data))))

(defun uuid-v4 ()
  "Return a random version 4 UUID string."
  (let ((octets (crypto:random-data 16)))
    (setf (aref octets 6) (logior #x40 (logand (aref octets 6) #x0f))
          (aref octets 8) (logior #x80 (logand (aref octets 8) #x3f)))
    (format nil "~{~(~2,'0x~)~}-~{~(~2,'0x~)~}-~{~(~2,'0x~)~}-~{~(~2,'0x~)~}-~{~(~2,'0x~)~}"
            (coerce (subseq octets 0 4) 'list) (coerce (subseq octets 4 6) 'list)
            (coerce (subseq octets 6 8) 'list) (coerce (subseq octets 8 10) 'list)
            (coerce (subseq octets 10 16) 'list))))

(defun device-id ()
  "Return this installation's UUID from the credentials file, creating it on first use."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let ((data (read-credentials)))
      (unless (gethash "deviceId" data)
        (setf (gethash "deviceId" data) (uuid-v4))
        (write-credentials data))
      (gethash "deviceId" data))))

(defun chatgpt-entry (tokens client-id)
  "Return the openaiChatGPT entry for token response TOKENS and the issued CLIENT-ID, signalling
CL-AG-ERROR when TOKENS lacks a refresh token, a scope with *chatgpt-direct-scope* or expires_in."
  (let ((scope (gethash "scope" tokens)))
    (unless (stringp (gethash "refresh_token" tokens))
      (error 'cl-ag-error :format-control "The ChatGPT token response has no refresh token."))
    (unless (and (stringp scope)
                 (member *chatgpt-direct-scope* (uiop:split-string scope) :test #'string=))
      (error 'cl-ag-error :format-control "The ChatGPT grant does not include ~a."
                          :format-arguments (list *chatgpt-direct-scope*)))
    (unless (realp (gethash "expires_in" tokens))
      (error 'cl-ag-error :format-control "The ChatGPT token response has no expires_in."))
    (update-credential-tokens (json-object "clientId" client-id "scope" scope) tokens)))

(defun chatgpt-login (&key (on-url #'open-in-browser) (timeout *mcp-oauth-login-timeout*))
  "Sign in with ChatGPT and store the credential; return T.
Registers a client for cl-ag through OpenAI's dynamic agent client, calls ON-URL with the
authorization URL, waits up to TIMEOUT seconds for the browser's callback on
*chatgpt-redirect-uri* and exchanges the code, with its PKCE verifier, for the client the
callback names."
  (let ((listener (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (let ((verifier (base64url (crypto:random-data 32)))
               (state (base64url (crypto:random-data 32)))
               (authorize (uri:uri *chatgpt-authorize-url*)))
           (handler-case (sb-bsd-sockets:socket-bind listener #(127 0 0 1) *chatgpt-callback-port*)
             (sb-bsd-sockets:address-in-use-error ()
               (error 'cl-ag-error :format-control "Port ~d is in use, probably by an unfinished login in another session or by the Codex CLI. Cancel that login and try again."
                                   :format-arguments (list *chatgpt-callback-port*))))
           (sb-bsd-sockets:socket-listen listener 8)
           (setf (uri:uri-query-params authorize)
                 `(("client_id" . "dynamic_agent_client")
                   ("agent_name_hint" . "cl-ag")
                   ("ext_agent_host_id" . ,(format nil "urn:uuid:~a" (device-id)))
                   ("response_type" . "code")
                   ("redirect_uri" . ,*chatgpt-redirect-uri*)
                   ("resource" . ,*chatgpt-resource*)
                   ("scope" . ,*chatgpt-scope*)
                   ("state" . ,state)
                   ("code_challenge" . ,(pkce-challenge verifier))
                   ("code_challenge_method" . "S256")
                   ("nonce" . ,(base64url (crypto:random-data 32)))))
           (funcall on-url (uri:render-uri authorize))
           (multiple-value-bind (code params)
               (await-oauth-callback listener state timeout :path "/auth/callback")
             (let ((client-id (or (cdr (assoc "client_id" params :test #'string=))
                                  (error 'cl-ag-error :format-control "The ChatGPT callback has no issued client ID."))))
               (multiple-value-bind (tokens status)
                   (oauth-token-request *chatgpt-token-url*
                                        `(("grant_type" . "authorization_code")
                                          ("client_id" . ,client-id)
                                          ("code" . ,code)
                                          ("code_verifier" . ,verifier)
                                          ("redirect_uri" . ,*chatgpt-redirect-uri*)
                                          ("resource" . ,*chatgpt-resource*)))
                 (unless tokens
                   (error 'cl-ag-error :format-control "ChatGPT token exchange failed: HTTP ~a."
                                       :format-arguments (list status)))
                 (unless (stringp (gethash "id_token" tokens))
                   (error 'cl-ag-error :format-control "The ChatGPT token response has no ID token."))
                 (store-chatgpt-credential (chatgpt-entry tokens client-id))
                 t))))
      (sb-bsd-sockets:socket-close listener))))

(defun refresh-chatgpt-credential ()
  "Refresh the ChatGPT access token and return it, or NIL when no refresh token is stored or the
refresh fails; a refresh the token endpoint refuses removes the entry, so the user must sign in again."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let ((entry (chatgpt-credential)))
      (when entry
        (multiple-value-bind (tokens status)
            (oauth-token-request *chatgpt-token-url*
                                 `(("grant_type" . "refresh_token")
                                   ("client_id" . ,(gethash "clientId" entry))
                                   ("refresh_token" . ,(gethash "refreshToken" entry))
                                   ("resource" . ,*chatgpt-resource*)))
          (cond (tokens
                 (let ((new (chatgpt-entry tokens (gethash "clientId" entry))))
                   (store-chatgpt-credential new)
                   (gethash "accessToken" new)))
                (t
                 (when (and (integerp status) (<= 400 status 499))
                   (store-chatgpt-credential nil))
                 nil)))))))

(defun chatgpt-access-token ()
  "Return the stored ChatGPT access token, refreshed first when it expires within
*chatgpt-expiry-margin-ms*, or NIL when none is usable."
  (bt:with-recursive-lock-held (*mcp-credentials-lock*)
    (let ((entry (chatgpt-credential)))
      (cond ((null entry) nil)
            ((> (gethash "expiresAt" entry) (+ (unix-millis) *chatgpt-expiry-margin-ms*))
             (gethash "accessToken" entry))
            (t (refresh-chatgpt-credential))))))

(defun openai-bearer-token (variable)
  "Return the token requests authenticated by VARIABLE send: the Sign in with ChatGPT access token
when VARIABLE is OPENAI_API_KEY and one is stored, else VARIABLE's API key."
  (or (and (string= variable "OPENAI_API_KEY") (chatgpt-access-token))
      (required-api-key variable)))
