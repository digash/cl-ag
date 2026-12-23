;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defparameter *kb-pred-kind* "urn:cl-ag:kb:kind"
  "Canonical IRI for a structured knowledge entry's kind.")

(defparameter *kb-pred-scope* "urn:cl-ag:kb:scope"
  "Canonical IRI for a structured knowledge entry's scope.")

(defparameter *kb-pred-priority* "urn:cl-ag:kb:priority"
  "Canonical IRI for a structured knowledge entry's injection priority.")

(defparameter *kb-pred-body* "urn:cl-ag:kb:body"
  "Canonical IRI for a structured knowledge entry's Markdown body.")

(defparameter *kb-pred-order* "urn:cl-ag:kb:order"
  "Canonical IRI for a structured knowledge entry's deterministic sort order.")

(defparameter *knowledge-predicates*
  '("kb:kind" "kb:scope" "kb:priority" "kb:body" "kb:order"
    "urn:cl-ag:kb:kind" "urn:cl-ag:kb:scope" "urn:cl-ag:kb:priority"
    "urn:cl-ag:kb:body" "urn:cl-ag:kb:order"
    "dcterms:title" "dcterms:description")
  "Compact and expanded predicates belonging to structured KB knowledge entries.")

(defparameter *knowledge-kinds*
  '("policy" "instruction" "feedback" "project" "reference" "user" "skill")
  "Allowed kb:kind values for structured knowledge entries.")

(defparameter *knowledge-priorities*
  '("always" "index")
  "Allowed kb:priority values: always (inject into Turn-0 system prompt) or index (compact summary in <kb_context>).")

(defparameter *knowledge-secret-scanner*
  (re:create-scanner
   "(?:-----BEGIN\\s[A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\\s+[A-Za-z0-9._-]{20,}|://[^/\\s:@]+:[^@\\s${}<>]+@|(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)\\s*[:=]\\s*[\"']?[A-Za-z0-9+/=_-]{20,})")
  "Scanner rejecting real private keys, tokens, or embedded credentials without rejecting prose that mentions secret names.")

(defvar *claude-project-scope-aliases* '()
  "Site-specific mapping from Claude project directory names to canonical KB knowledge scopes; set it in the site init file.")

(defun knowledge-text-safe-p (text)
  "Return T when TEXT is a non-empty string containing no detected credentials or reader-eval macros."
  (and (stringp text)
       (plusp (length text))
       (null (search "#." text))
       (null (re:scan *knowledge-secret-scanner* text))))

(defun normalize-knowledge-slug (raw)
  "Normalize RAW into a lowercase URL-safe slug for KB knowledge subject IRIs."
  (let* ((lower (string-downcase (string-trim '(#\Space #\Tab #\Newline #\Return) (or raw ""))))
         (clean (re:regex-replace-all "[^a-z0-9._-]+" lower "-"))
         (trimmed (string-trim "-." clean)))
    (if (plusp (length trimmed))
        (if (> (length trimmed) 80) (subseq trimmed 0 80) trimmed)
        "entry")))

(defun knowledge-subject-iri (scope slug)
  "Construct the canonical subject IRI for a KB knowledge entry under SCOPE and SLUG."
  (format nil "urn:cl-ag:knowledge:~a:~a"
          (normalize-knowledge-slug scope)
          (normalize-knowledge-slug slug)))

(defun knowledge-environment (scope)
  "Construct the canonical KB environment tag for knowledge entries under SCOPE."
  (format nil "knowledge/~a" (normalize-knowledge-slug scope)))

(defun cwd-project-scope (cwd)
  "Derive the canonical KB knowledge scope slug from working directory path CWD."
  (if (and (stringp cwd) (plusp (length cwd)))
      (let* ((trimmed (string-right-trim "/" cwd))
             (slash (position #\/ trimmed :from-end t))
             (leaf (if slash (subseq trimmed (1+ slash)) trimmed)))
        (normalize-knowledge-slug (if (plusp (length leaf)) leaf "default")))
      "default"))

(defun claim-object-string (claim)
  "Extract the string representation of CLAIM's :OBJECT field."
  (let ((obj (getf claim :object)))
    (cond
      ((and (listp obj) (member :literal obj))
       (princ-to-string (getf obj :literal)))
      ((typed-literal-p obj)
       (princ-to-string (getf obj :value)))
      ((stringp obj) obj)
      (t (princ-to-string obj)))))

(defun canonical-knowledge-predicate (pred)
  "Normalize PRED into its canonical compact knowledge keyword (:kind, :scope, :priority, :order, :title, :description, :body) or NIL."
  (cond
    ((or (string= pred "kb:kind") (string= pred *kb-pred-kind*)) :kind)
    ((or (string= pred "kb:scope") (string= pred *kb-pred-scope*)) :scope)
    ((or (string= pred "kb:priority") (string= pred *kb-pred-priority*)) :priority)
    ((or (string= pred "kb:order") (string= pred *kb-pred-order*)) :order)
    ((or (string= pred "kb:body") (string= pred *kb-pred-body*)) :body)
    ((or (string= pred "dcterms:title") (string= pred "http://purl.org/dc/terms/title")) :title)
    ((or (string= pred "dcterms:description") (string= pred "http://purl.org/dc/terms/description")) :description)
    (t nil)))

(defun knowledge-predicate-p (predicate)
  "Return T when compact or expanded PREDICATE belongs to a structured knowledge entry."
  (and (stringp predicate)
       (not (null (canonical-knowledge-predicate predicate)))))

(defun first-nonempty-summary (body &optional (max-len 180))
  "Derive a clean single-line summary from Markdown prose BODY up to MAX-LEN characters."
  (let ((lines (uiop:split-string (or body "") :separator '(#\Newline))))
    (dolist (raw lines "")
      (let ((trimmed (string-trim '(#\Space #\Tab #\Return #\- #\* #\# #\` #\>) raw)))
        (when (and (plusp (length trimmed))
                   (not (uiop:string-prefix-p "```" trimmed)))
          (return-from first-nonempty-summary
            (single-line-preview trimmed max-len)))))))

(defun knowledge-request-id (prefix subject predicate value source revision)
  "Build an idempotent content-hashed request ID for a knowledge triple observation."
  (format nil "~a-~a"
          prefix
          (subseq (sha256-hex (format nil "~a|~a|~a|~a|~a"
                                      subject predicate value source revision))
                  0 20)))

(defun kb-knowledge-put (kb ctx &key scope slug kind (priority "index") title description body
                                     (order "500") (source "kb-knowledge") (revision "v1")
                                     (retract-old t) supersedes)
  "Store or update one structured knowledge entry in KB under SCOPE and SLUG.
Validates kind, priority, and secret safety, retracts superseded claims for the same
subject when RETRACT-OLD is true, and commits canonical triples idempotently."
  (let* ((norm-scope (normalize-knowledge-slug (or scope "global")))
         (norm-slug (normalize-knowledge-slug (or slug title "entry")))
         (norm-kind (string-downcase (string-trim '(#\Space #\Tab) (or kind "reference"))))
         (norm-prio (string-downcase (string-trim '(#\Space #\Tab) (or priority "index"))))
         (clean-title (string-trim '(#\Space #\Tab #\Newline #\Return) (or title norm-slug)))
         (clean-body (string-trim '(#\Newline #\Return) (or body "")))
         (clean-desc (string-trim '(#\Space #\Tab #\Newline #\Return)
                                  (if (and (stringp description) (plusp (length description)))
                                      description
                                      (first-nonempty-summary clean-body))))
         (clean-order (if (integerp order) (format nil "~3,'0d" order) (or order "500")))
         (subj (knowledge-subject-iri norm-scope norm-slug))
         (env (knowledge-environment norm-scope)))
    (unless (member norm-kind *knowledge-kinds* :test #'string=)
      (contract-fail :invalid "Invalid knowledge kind ~s (expected one of ~{~a~^, ~})."
                     norm-kind *knowledge-kinds*))
    (unless (member norm-prio *knowledge-priorities* :test #'string=)
      (contract-fail :invalid "Invalid knowledge priority ~s (expected always or index)." norm-prio))
    (unless (knowledge-text-safe-p clean-title)
      (contract-fail :invalid "Knowledge title rejected: empty, reader-eval, or credential-bearing."))
    (unless (knowledge-text-safe-p clean-body)
      (contract-fail :invalid "Knowledge body rejected: empty, reader-eval, or credential-bearing."))
    (when (and (plusp (length clean-desc)) (not (knowledge-text-safe-p clean-desc)))
      (contract-fail :invalid "Knowledge description rejected: reader-eval or credential-bearing."))
    (let* ((desired
             (remove nil
                     (list (list :kind *kb-pred-kind* norm-kind "xsd:string")
                           (list :scope *kb-pred-scope* norm-scope "xsd:string")
                           (list :priority *kb-pred-priority* norm-prio "xsd:string")
                           (list :order *kb-pred-order* clean-order "xsd:string")
                           (list :title "dcterms:title" clean-title "xsd:string")
                           (when (plusp (length clean-desc))
                             (list :description "dcterms:description" clean-desc "xsd:string"))
                           (list :body *kb-pred-body* clean-body "text/markdown"))))
           (existing-map (make-hash-table :test #'eq))
           (retracted 0)
           (committed 0)
           (skipped 0)
           (last-seq 0))
      (let* ((lu (kb:client-request
                  kb
                  (list :v 1 :op :lookup
                        :request (format nil "kput-lu-~a-~d" norm-slug (get-universal-time))
                        :data (list :subject subj :limit 50))
                  ctx))
             (existing (getf (getf lu :data) :claims)))
        (dolist (c existing)
          (when (getf c :current)
            (let ((slot (canonical-knowledge-predicate (getf c :predicate))))
              (when slot
                (push c (gethash slot existing-map)))))))
      (dolist (spec desired)
        (destructuring-bind (slot pred val dt) spec
          (let* ((prevs (gethash slot existing-map))
                 (exact (find-if (lambda (c) (string= (claim-object-string c) val)) prevs)))
            (when retract-old
              (dolist (old prevs)
                (unless (eq old exact)
                  (let ((ret (kb:client-request
                              kb
                              (list :v 1 :op :retract
                                    :request (format nil "kret-~a-~a"
                                                     (getf old :id)
                                                     (subseq (sha256-hex val) 0 8))
                                    :data (list :claim (getf old :id)
                                                :reason "superseded by knowledge update"))
                              ctx)))
                    (unless (getf ret :error)
                      (incf retracted))))))
            (if exact
                (progn
                  (incf skipped)
                  (setf last-seq (max last-seq (or (getf exact :seq) 0))))
                (let* ((req-id (knowledge-request-id "kobs" subj pred val source revision))
                       (rep (kb:client-request
                             kb
                             (list :v 1 :op :observe
                                   :request req-id
                                   :data (list :attempt "knowledge-put"
                                               :subject subj
                                               :predicate pred
                                               :object (list :literal val :datatype dt)
                                               :source source
                                               :revision revision
                                               :environment env
                                               :at (iso-timestamp)))
                             ctx)))
                  (when (getf rep :error)
                    (contract-fail (or (getf (getf rep :error) :code) :invalid)
                                   "KB rejected knowledge triple ~a ~a: ~a"
                                   subj pred (getf (getf rep :error) :message)))
                  (incf committed)
                  (setf last-seq (max last-seq (or (getf rep :revision) 0))))))))
      (when (and (stringp supersedes) (plusp (length supersedes)))
        (let ((srep (kb:client-request
                     kb
                     (list :v 1 :op :observe
                           :request (knowledge-request-id "ksup" subj "prov:wasDerivedFrom" supersedes source revision)
                           :data (list :attempt "knowledge-put"
                                       :subject subj
                                       :predicate "prov:wasDerivedFrom"
                                       :object supersedes
                                       :source source
                                       :revision revision
                                       :environment env
                                       :at (iso-timestamp)))
                     ctx)))
          (when (getf srep :revision)
            (setf last-seq (max last-seq (getf srep :revision))))))
      (list :subject subj
            :scope norm-scope
            :slug norm-slug
            :kind norm-kind
            :priority norm-prio
            :title clean-title
            :committed committed
            :unchanged skipped
            :retracted retracted
            :revision last-seq))))

(defun assemble-knowledge-entries (claims)
  "Group flat knowledge CLAIMS by subject IRI into sorted structured entry plists."
  (let ((by-subj (make-hash-table :test #'equal)))
    (dolist (c claims)
      (when (getf c :current)
        (let* ((subj (getf c :subject))
               (slot (canonical-knowledge-predicate (getf c :predicate)))
               (val (claim-object-string c)))
          (when (and slot (stringp subj) (uiop:string-prefix-p "urn:cl-ag:knowledge:" subj))
            (let ((entry (or (gethash subj by-subj)
                             (let ((e (list :subject subj
                                            :scope ""
                                            :slug ""
                                            :kind ""
                                            :priority "index"
                                            :order "500"
                                            :title ""
                                            :description ""
                                            :body ""
                                            :source (or (getf c :source) "")
                                            :revision (or (getf c :revision) "")
                                            :seq (or (getf c :seq) 0))))
                               (setf (gethash subj by-subj) e)
                               e))))
              (setf (getf entry :seq) (max (getf entry :seq) (or (getf c :seq) 0)))
              (when (zerop (length (getf entry :source)))
                (setf (getf entry :source) (or (getf c :source) "")))
              (setf (getf entry slot) val))))))
    (let ((entries nil))
      (maphash (lambda (subj entry)
                 (let* ((rest-id (subseq subj (length "urn:cl-ag:knowledge:")))
                        (colon (position #\: rest-id)))
                   (when (and colon (zerop (length (getf entry :scope))))
                     (setf (getf entry :scope) (subseq rest-id 0 colon)))
                   (when colon
                     (setf (getf entry :slug) (subseq rest-id (1+ colon)))))
                 (push entry entries))
               by-subj)
      (sort entries
            (lambda (a b)
              (let ((oa (or (getf a :order) "500"))
                    (ob (or (getf b :order) "500")))
                (cond
                  ((string/= oa ob) (string< oa ob))
                  ((string/= (getf a :scope) (getf b :scope))
                   (string< (getf a :scope) (getf b :scope)))
                  (t (string< (getf a :title) (getf b :title))))))))))

(defun fetch-scope-metadata-claims (kb ctx scope)
  "Fetch all lightweight metadata claims (excluding kb:body) for SCOPE across separate per-predicate lookups."
  (let ((env (knowledge-environment scope))
        (for-prov (not (null (getf ctx :for-provider))))
        (claims nil)
        (max-rev 0))
    (dolist (pred (list *kb-pred-kind* *kb-pred-priority* *kb-pred-order*
                        "dcterms:title" "dcterms:description"))
      (let ((rep (kb:client-request
                  kb
                  (list :v 1 :op :lookup
                        :request (format nil "kmeta-~d-~d" (get-universal-time) (random 100000))
                        :data (list :environment env
                                    :predicate pred
                                    :for-provider for-prov
                                    :limit 200))
                  ctx)))
        (when (null (getf rep :error))
          (setf max-rev (max max-rev (or (getf rep :revision) 0)))
          (dolist (c (getf (getf rep :data) :claims))
            (push c claims)))))
    (values claims max-rev)))

(defun fetch-subject-body (kb ctx subject)
  "Fetch the active kb:body string for knowledge entry SUBJECT, or empty string if absent."
  (let* ((rep (kb:client-request
               kb
               (list :v 1 :op :lookup
                     :request (format nil "kbody-~d-~d" (get-universal-time) (random 100000))
                     :data (list :subject subject
                                 :predicate *kb-pred-body*
                                 :for-provider (not (null (getf ctx :for-provider)))
                                 :limit 10))
               ctx))
         (claims (and (null (getf rep :error)) (getf (getf rep :data) :claims)))
         (active (find-if (lambda (c) (getf c :current)) claims)))
    (if active (claim-object-string active) "")))

(defun kb-knowledge-entries (kb ctx &key scope subject kind priority query (include-body t) (limit 200))
  "Query KB for assembled structured knowledge entries filtered by SCOPE, SUBJECT, KIND, PRIORITY, or QUERY.
Fetches lightweight metadata first so large scopes never exceed socket frame limits or lookup caps."
  (if (and (stringp subject) (plusp (length subject)))
      (let* ((rep (kb:client-request
                   kb
                   (list :v 1 :op :lookup
                         :request (format nil "ksubj-~d-~d" (get-universal-time) (random 100000))
                         :data (list :subject subject
                                     :for-provider (not (null (getf ctx :for-provider)))
                                     :limit 50))
                   ctx))
             (claims (and (null (getf rep :error)) (getf (getf rep :data) :claims)))
             (entries (assemble-knowledge-entries claims)))
        (values (if include-body
                    entries
                    (mapcar (lambda (e) (let ((c (copy-list e))) (remf c :body) c)) entries))
                (or (getf rep :revision) 0)))
      (multiple-value-bind (meta-claims rev)
          (if (and (stringp scope) (plusp (length scope)))
              (fetch-scope-metadata-claims kb ctx scope)
              (let ((rep (kb:client-request
                          kb
                          (list :v 1 :op :lookup
                                :request (format nil "kall-~d-~d" (get-universal-time) (random 100000))
                                :data (list :for-provider (not (null (getf ctx :for-provider)))
                                            :limit 200))
                          ctx)))
                (values (and (null (getf rep :error)) (getf (getf rep :data) :claims))
                        (or (getf rep :revision) 0))))
        (let* ((entries (assemble-knowledge-entries meta-claims))
               (needle (string-downcase (string-trim '(#\Space #\Tab) (or query ""))))
               (filtered nil))
          (dolist (e entries)
            (when (and (or (null kind) (string-equal kind (getf e :kind)))
                       (or (null priority) (string-equal priority (getf e :priority))))
              (let* ((meta-match (or (zerop (length needle))
                                     (search needle
                                             (string-downcase
                                              (format nil "~a ~a ~a ~a ~a"
                                                      (getf e :subject) (getf e :scope) (getf e :kind)
                                                      (getf e :title) (getf e :description))))))
                     (need-body (or include-body (and (plusp (length needle)) (not meta-match))))
                     (body (if need-body (fetch-subject-body kb ctx (getf e :subject)) "")))
                (when (or meta-match
                          (and (plusp (length needle))
                               (search needle (string-downcase body))))
                  (if include-body
                      (progn
                        (setf (getf e :body) body)
                        (push e filtered))
                      (let ((copy (copy-list e)))
                        (remf copy :body)
                        (push copy filtered)))
                  (when (>= (length filtered) limit)
                    (return))))))
          (values (nreverse filtered) rev)))))

(defun kb-knowledge-all-scopes (kb ctx)
  "Return the sorted list of all distinct scopes currently storing knowledge entries in KB."
  (let* ((rep (kb:client-request
               kb
               (list :v 1 :op :lookup
                     :request (format nil "kscopes-~d" (get-universal-time))
                     :data (list :predicate *kb-pred-scope*
                                 :for-provider (not (null (getf ctx :for-provider)))
                                 :limit 500))
               ctx))
         (claims (and (null (getf rep :error)) (getf (getf rep :data) :claims)))
         (seen (make-hash-table :test #'equal))
         (out nil))
    (dolist (c claims)
      (when (getf c :current)
        (let ((s (claim-object-string c)))
          (when (and (plusp (length s)) (null (gethash s seen)))
            (setf (gethash s seen) t)
            (push s out)))))
    (sort out #'string<)))

(defun kb-knowledge-search (kb ctx &key scope subject kind priority query (include-body t) (limit 25))
  "Search structured KB knowledge entries across SCOPE or all known scopes when SCOPE is NIL."
  (if (or subject scope)
      (multiple-value-bind (entries rev)
          (kb-knowledge-entries kb ctx :scope scope :subject subject :kind kind
                                       :priority priority :query query
                                       :include-body include-body :limit limit)
        (list :revision rev :count (length entries) :entries entries))
      (let ((all nil)
            (max-rev 0))
        (dolist (sc (kb-knowledge-all-scopes kb ctx))
          (multiple-value-bind (entries rev)
              (kb-knowledge-entries kb ctx :scope sc :kind kind :priority priority
                                           :query query :include-body include-body :limit limit)
            (setf max-rev (max max-rev rev))
            (dolist (e entries)
              (push e all))))
        (let ((trimmed (subseq (nreverse all) 0 (min limit (length all)))))
          (list :revision max-rev :count (length trimmed) :entries trimmed)))))

(defun kb-render-always-instructions (kb ctx scope &key kinds (max-chars 24000))
  "Render priority=\"always\" knowledge entries for SCOPE (optionally filtered by KINDS) as Markdown.
Returns NIL when KB is unavailable or contains no matching entries."
  (when kb
    (let* ((entries (ignore-errors
                      (kb-knowledge-entries kb ctx :scope scope :priority "always"
                                                   :include-body t :limit 200)))
           (matched (remove-if-not
                     (lambda (e)
                       (and (plusp (length (getf e :body)))
                            (or (null kinds)
                                (member (getf e :kind) kinds :test #'string-equal))))
                     entries)))
      (when matched
        (let ((text (with-output-to-string (out)
                      (loop for e in matched
                            for idx from 0
                            do (when (plusp idx) (format out "~%~%"))
                               (format out "## ~a~%~%~a"
                                       (getf e :title)
                                       (string-trim '(#\Newline #\Return) (getf e :body)))))))
          (if (and max-chars (> (length text) max-chars))
              (format nil "~a~%[KB instructions truncated]" (subseq text 0 max-chars))
              text))))))

(defun kb-load-skills (kb ctx scopes)
  "Load kind=\"skill\" knowledge entries from KB across SCOPES as (:name :description :path :body) plists.
Earlier scopes in SCOPES take precedence when skill names collide."
  (when kb
    (let ((seen (make-hash-table :test #'equal))
          (skills nil))
      (dolist (sc (remove-duplicates (remove nil scopes) :test #'string= :from-end t))
        (let ((entries (ignore-errors
                         (kb-knowledge-entries kb ctx :scope sc :kind "skill"
                                                      :include-body t :limit 200))))
          (dolist (e entries)
            (let* ((raw-name (or (getf e :slug) (getf e :title)))
                   (name (and (stringp raw-name)
                              (string-trim '(#\Space #\Tab #\Return #\Newline) raw-name))))
              (when (and name (plusp (length name)) (null (gethash name seen)))
                (setf (gethash name seen) t)
                (let ((desc (getf e :description)))
                  (push (list :name name
                              :description (if (and (stringp desc) (plusp (length desc)))
                                               desc
                                               (format nil "Run skill ~a" name))
                              :path (or (getf e :subject) (format nil "kb:~a:~a" sc name))
                              :body (or (getf e :body) ""))
                        skills)))))))
      (nreverse skills))))

(defun kb-render-index-entries (kb ctx scopes)
  "Collect compact (ID . LINE) pairs for priority=\"index\" knowledge entries across SCOPES."
  (let ((pairs nil)
        (seen (make-hash-table :test #'equal)))
    (dolist (sc (remove-duplicates (remove nil scopes) :test #'string=))
      (let ((entries (ignore-errors
                       (kb-knowledge-entries kb ctx :scope sc :priority "index"
                                                    :include-body nil :limit 200))))
        (dolist (e entries)
          (let ((subj (getf e :subject)))
            (unless (gethash subj seen)
              (setf (gethash subj seen) t)
              (let* ((desc (getf e :description))
                     (line (format nil "[~a] (~a/~a) ~a~@[ — ~a~]"
                                   subj
                                   (getf e :scope)
                                   (getf e :kind)
                                   (getf e :title)
                                   (when (and (stringp desc) (plusp (length desc)))
                                     (single-line-preview desc 140)))))
                (push (cons subj line) pairs)))))))
    (nreverse pairs)))

(defun export-knowledge-markdown (kb ctx scope)
  "Project all KB knowledge entries for SCOPE to clean Markdown for external tools or inspection."
  (multiple-value-bind (entries rev)
      (kb-knowledge-entries kb ctx :scope scope :include-body t :limit 500)
    (with-output-to-string (out)
      (format out "# Knowledge (~a, KB rev ~d)~%" scope rev)
      (dolist (e entries)
        (format out "~%## ~a~%" (getf e :title))
        (format out "<!-- subject: ~a | kind: ~a | priority: ~a | source: ~a -->~%~%"
                (getf e :subject) (getf e :kind) (getf e :priority) (getf e :source))
        (write-string (string-trim '(#\Newline #\Return) (getf e :body)) out)
        (terpri out)))))

(defun parse-frontmatter-markdown (text)
  "Parse optional YAML frontmatter from Markdown TEXT and return (:name :description :kind :modified :body)."
  (let ((lines (uiop:split-string (or text "") :separator '(#\Newline))))
    (if (and lines (string= (string-trim '(#\Space #\Tab #\Return) (first lines)) "---"))
        (let ((end-idx (position "---" (rest lines)
                                 :test (lambda (a b)
                                         (string= a (string-trim '(#\Space #\Tab #\Return) b))))))
          (if end-idx
              (let ((fm-lines (subseq (rest lines) 0 end-idx))
                    (body-lines (subseq (rest lines) (1+ end-idx)))
                    (name nil)
                    (desc nil)
                    (kind nil)
                    (modified nil))
                (dolist (line fm-lines)
                  (let ((trimmed (string-trim '(#\Space #\Tab #\Return) line)))
                    (re:register-groups-bind (k v) ("^([A-Za-z0-9_-]+):\\s*(.*)$" trimmed)
                      (let ((clean-v (string-trim '(#\" #\' #\Space #\Tab) v)))
                        (cond
                          ((and (string-equal k "name") (plusp (length clean-v)))
                           (setf name clean-v))
                          ((and (string-equal k "description") (plusp (length clean-v)))
                           (setf desc clean-v))
                          ((and (string-equal k "type") (plusp (length clean-v)))
                           (setf kind clean-v))
                          ((and (string-equal k "modified") (plusp (length clean-v)))
                           (setf modified clean-v)))))))
                (list :name name
                      :description desc
                      :kind kind
                      :modified modified
                      :body (string-trim '(#\Newline #\Return #\Space #\Tab)
                                         (format nil "~{~a~^~%~}" body-lines))))
              (list :name nil :description nil :kind nil :modified nil :body text)))
        (list :name nil :description nil :kind nil :modified nil :body text))))

(defun parse-markdown-sections (text &key default-title)
  "Split Markdown TEXT on top-level ## headings into ordered (:title :slug :body :order) plists."
  (let ((lines (uiop:split-string (or text "") :separator '(#\Newline)))
        (in-fence nil)
        (doc-title default-title)
        (cur-title nil)
        (cur-lines nil)
        (sections nil)
        (idx 0))
    (flet ((flush ()
             (let ((body (string-trim '(#\Newline #\Return #\Space #\Tab)
                                      (format nil "~{~a~^~%~}" (nreverse cur-lines)))))
               (when (plusp (length body))
                 (incf idx)
                 (let ((title (or cur-title doc-title "Overview")))
                   (push (list :title title
                               :slug (normalize-knowledge-slug title)
                               :body body
                               :order (format nil "~3,'0d" idx))
                         sections))))
             (setf cur-lines nil)))
      (dolist (raw lines)
        (let ((line (string-right-trim '(#\Return) raw)))
          (cond
            ((re:scan "^```" (string-trim '(#\Space #\Tab) line))
             (setf in-fence (not in-fence))
             (push line cur-lines))
            ((and (not in-fence) (re:scan "^#\\s+(.+)$" line))
             (re:register-groups-bind (title) ("^#\\s+(.+)$" line)
               (unless doc-title
                 (setf doc-title (string-trim '(#\Space #\Tab) title)))))
            ((and (not in-fence) (re:scan "^##\\s+(.+)$" line))
             (flush)
             (re:register-groups-bind (title) ("^##\\s+(.+)$" line)
               (setf cur-title (string-trim '(#\Space #\Tab) title))))
            (t
             (push line cur-lines)))))
      (flush))
    (nreverse sections)))

(defun import-memory-file-into-kb (kb ctx path &key scope (revision "memory-migration"))
  "Import one Claude project memory Markdown file at PATH into KB under SCOPE."
  (let* ((text (uiop:read-file-string path :external-format :utf-8))
         (parsed (parse-frontmatter-markdown text))
         (stem (pathname-name path))
         (raw-kind (string-downcase (or (getf parsed :kind) "")))
         (kind (cond
                 ((member raw-kind *knowledge-kinds* :test #'string=) raw-kind)
                 ((uiop:string-prefix-p "feedback" stem) "feedback")
                 ((uiop:string-prefix-p "project" stem) "project")
                 ((uiop:string-prefix-p "reference" stem) "reference")
                 ((uiop:string-prefix-p "user" stem) "user")
                 (t "reference")))
         (title (or (getf parsed :name) stem))
         (desc (getf parsed :description))
         (body (getf parsed :body))
         (priority (if (and (string= (normalize-knowledge-slug scope) "global")
                            (string= kind "feedback"))
                       "always"
                       "index")))
    (kb-knowledge-put kb ctx
                      :scope scope
                      :slug stem
                      :kind kind
                      :priority priority
                      :title title
                      :description desc
                      :body body
                      :order "400"
                      :source (format nil "file:~a" (namestring path))
                      :revision revision)))

(defun import-markdown-doc-into-kb (kb ctx path &key scope (kind "instruction") (priority "always")
                                                    (split-sections t) slug-prefix title-override
                                                    (order-offset 0) (revision "doc-migration")
                                                    always-section-titles (continue-on-error nil))
  "Import a Markdown instruction, policy, or skill document at PATH into KB under SCOPE.
When SPLIT-SECTIONS is true, splits on ## headings and assigns ALWAYS priority to all sections
unless ALWAYS-SECTION-TITLES is provided, in which case only matching sections receive ALWAYS."
  (let* ((text (uiop:read-file-string path :external-format :utf-8))
         (src (format nil "file:~a" (namestring path)))
         (results nil)
         (section-errors nil))
    (if split-sections
        (let ((sections (parse-markdown-sections text :default-title title-override)))
          (loop for sec in sections
                for n from 1
                for sec-title = (getf sec :title)
                for sec-slug = (if slug-prefix
                                   (format nil "~a-~a" slug-prefix (getf sec :slug))
                                   (getf sec :slug))
                for sec-prio = (if always-section-titles
                                   (if (member sec-title always-section-titles :test #'string-equal)
                                       "always"
                                       "index")
                                   priority)
                do (flet ((put-sec ()
                            (push (kb-knowledge-put kb ctx
                                                    :scope scope
                                                    :slug sec-slug
                                                    :kind kind
                                                    :priority sec-prio
                                                    :title sec-title
                                                    :body (getf sec :body)
                                                    :order (+ order-offset (* n 10))
                                                    :source src
                                                    :revision revision)
                                  results)))
                       (if continue-on-error
                           (handler-case (put-sec)
                             (error (e)
                               (push (list :source (format nil "~a#~a" (namestring path) sec-slug)
                                           :message (princ-to-string e))
                                     section-errors)))
                           (put-sec)))))
        (let ((parsed (parse-frontmatter-markdown text)))
          (push (kb-knowledge-put kb ctx
                                  :scope scope
                                  :slug (or slug-prefix (pathname-name path))
                                  :kind kind
                                  :priority priority
                                  :title (or title-override (getf parsed :name) (pathname-name path))
                                  :description (getf parsed :description)
                                  :body (getf parsed :body)
                                  :order (+ order-offset 10)
                                  :source src
                                  :revision revision)
                results)))
    (values (nreverse results) (nreverse section-errors))))

(defun claude-project-dir->scope (dir-name)
  "Map a ~/.claude/projects/<DIR-NAME> folder name to a canonical KB knowledge scope."
  (or (cdr (assoc dir-name *claude-project-scope-aliases* :test #'string=))
      (let* ((parts (remove "" (uiop:split-string dir-name :separator '(#\-)) :test #'string=))
             (tail (car (last parts))))
        (normalize-knowledge-slug (or tail dir-name)))))

(defun retract-legacy-instruction-stubs (kb ctx)
  "Retract legacy heading-only instructions-import claims (urn:cl-ag:doc:*#h*) replaced by full KB knowledge entries."
  (let* ((lu (kb:client-request
              kb
              (list :v 1 :op :lookup
                    :request (format nil "ret-stubs-lu-~d" (get-universal-time))
                    :data (list :project "instructions" :limit 500))
              ctx))
         (claims (and (null (getf lu :error)) (getf (getf lu :data) :claims)))
         (retracted 0))
    (dolist (c claims)
      (when (and (getf c :current)
                 (string= (or (getf c :attempt) "") "instructions-import"))
        (let ((rep (kb:client-request
                    kb
                    (list :v 1 :op :retract
                          :request (format nil "ret-stub-~a" (getf c :id))
                          :data (list :claim (getf c :id)
                                      :reason "replaced by full structured kb knowledge entries"))
                    ctx)))
          (unless (getf rep :error)
            (incf retracted)))))
    retracted))

(defun migrate-all-knowledge-files (kb ctx &key (home (namestring (user-homedir-pathname)))
                                                (retract-legacy-stubs t))
  "Migrate all global instructions, project AGENTS.md/CLAUDE.md docs, skills, and Claude memory
files under HOME into structured KB knowledge entries. Idempotent across repeated runs."
  (let* ((h (string-right-trim "/" home))
         (entries-imported 0)
         (claims-committed 0)
         (claims-unchanged 0)
         (files-migrated nil)
         (errors nil)
         (stubs-retracted 0))
    (labels ((record-res (path res-or-list)
               (let ((lst (if (and (listp res-or-list) (keywordp (first res-or-list)))
                              (list res-or-list)
                              res-or-list)))
                 (push (namestring path) files-migrated)
                 (dolist (r lst)
                   (incf entries-imported)
                   (incf claims-committed (or (getf r :committed) 0))
                   (incf claims-unchanged (or (getf r :unchanged) 0)))))
             (maybe-import-doc (rel-path &rest args)
               (let ((full (format nil "~a/~a" h rel-path)))
                 (when (probe-file full)
                   (handler-case
                       (multiple-value-bind (res sec-errs)
                           (apply #'import-markdown-doc-into-kb kb ctx full :continue-on-error t args)
                         (record-res full res)
                         (dolist (se sec-errs) (push se errors)))
                     (error (e)
                       (push (list :source full :message (princ-to-string e)) errors)))))))
      (maybe-import-doc ".config/cl-ag/APPEND_SYSTEM.md"
                        :scope "global" :kind "policy" :priority "always"
                        :split-sections nil :slug-prefix "data-handling"
                        :title-override "Data handling" :order-offset 0)
      (maybe-import-doc ".config/cl-ag/AGENTS.md"
                        :scope "global" :kind "instruction" :priority "always"
                        :split-sections nil :slug-prefix "agent-shell-rendering"
                        :title-override "Math and charts in agent-shell" :order-offset 10)
      (maybe-import-doc ".claude/CLAUDE.md"
                        :scope "global" :kind "instruction" :priority "always"
                        :split-sections t :slug-prefix "claude-global"
                        :order-offset 100
                        :always-section-titles '("Git & Commits"
                                                 "Guix Configuration Management"
                                                 "Code Style"
                                                 "Communication Style"))
      (maybe-import-doc "src/guix-config/files/agents/skills/llm-wiki/SKILL.md"
                        :scope "org" :kind "skill" :priority "index"
                        :split-sections nil :slug-prefix "llm-wiki"
                        :title-override "llm-wiki" :order-offset 10)
      (maybe-import-doc "src/guix-config/AGENTS.md"
                        :scope "guix-config" :kind "instruction" :priority "always"
                        :split-sections t :order-offset 0
                        :always-section-titles '("Overview"
                                                 "Documentation Format"
                                                 "Comments and Docstrings"
                                                 "One Implementation"
                                                 "Script Languages"
                                                 "Data Handling"
                                                 "Behavior Rules"))
      (maybe-import-doc "org/AGENTS.md"
                        :scope "org" :kind "instruction" :priority "always"
                        :split-sections t :order-offset 20)
      (let ((projects-root (format nil "~a/.claude/projects/" h)))
        (when (probe-file projects-root)
          (dolist (pdir (sort (uiop:subdirectories projects-root) #'string< :key #'namestring))
            (let* ((dir-name (car (last (pathname-directory pdir))))
                   (scope (claude-project-dir->scope dir-name))
                   (mem-dir (merge-pathnames "memory/" pdir)))
              (when (probe-file mem-dir)
                (dolist (mf (sort (uiop:directory-files mem-dir "*.md") #'string< :key #'namestring))
                  (unless (string-equal (file-namestring mf) "MEMORY.md")
                    (handler-case
                        (record-res mf (import-memory-file-into-kb kb ctx mf :scope scope))
                      (error (e)
                        (push (list :source (namestring mf) :message (princ-to-string e)) errors))))))))))
      (when retract-legacy-stubs
        (setf stubs-retracted (retract-legacy-instruction-stubs kb ctx))))
    (list :files-migrated (length files-migrated)
          :entries-imported entries-imported
          :claims-committed claims-committed
          :claims-unchanged claims-unchanged
          :stubs-retracted stubs-retracted
          :errors (nreverse errors))))
