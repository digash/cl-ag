;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket I2: Org-mode knowledge adapter (synthetic-first, read-only, preview)
;;; ============================================================================

(defparameter *default-org-exclusions*
  '("hr/" "/hr/" "lab/" "sources/" "private" "secrets" "journal" "personal" ".git" "archive")
  "Default directory/file/tag exclusions respected BEFORE traversal or link following.")

(defparameter *org-secret-scanner*
  (re:create-scanner
   "(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|bearer\\s+[a-z0-9._-]+|-----begin\\s|akia[0-9a-z]{16}|ghp_[a-z0-9]+|sk-[a-z0-9]{16,}|://[^/\\s:@]+:[^@\\s]+@|keytab)")
  "Scanner rejecting credential-bearing lines before storage in the KB.")

(defun org-text-safe-p (text)
  "Return T when TEXT is non-empty and matches no credential pattern."
  (and (stringp text)
       (plusp (length text))
       (null (re:scan *org-secret-scanner* text))))

(defun org-sanitize-text (text)
  "Neutralize accidental Lisp reader-eval syntax in inert Org titles/links."
  (re:regex-replace-all "#\\." (or text "") "#_"))

(defun org-content-request-id (prefix subject predicate object source revision)
  "Build a content-hashed deduplication request ID so repeated identical triples
on the same page collapse cleanly into one KB claim and one VivaceGraph vertex."
  (format nil "~a-~a"
          prefix
          (subseq (sha256-hex (format nil "~a|~a|~a|~a|~a"
                                      subject predicate object source revision))
                  0 20)))

(defun org-path-excluded-p (path exclusions)
  "Return T when PATH matches any exclusion segment or substring BEFORE reading or traversing it."
  (let ((lower (string-downcase (namestring path))))
    (some (lambda (ex)
            (and (stringp ex) (plusp (length ex))
                 (not (null (search (string-downcase ex) lower)))))
          exclusions)))

(defun parse-org-text (text &key source-path (exclusions *default-org-exclusions*))
  "Parse Org-mode TEXT strictly as inert data.
Never evaluates #+begin_src blocks or follows excluded links.
Extracts stable headings (preferring :ID: / :CUSTOM_ID: so moved pages preserve identity),
source citations, non-excluded links, corrections, and open TODO actions (strictly as
informational metadata, NEVER execution authority)."
  (let ((lines (uiop:split-string (or text "") :separator '(#\Newline)))
        (in-src-block nil)
        (in-properties nil)
        (current-heading nil)
        (headings nil)
        (links nil)
        (citations nil)
        (corrections nil)
        (open-actions nil))
    (flet ((flush-heading ()
             (when current-heading
               (let* ((props (getf current-heading :properties))
                      (stable-id (or (cdr (assoc "ID" props :test #'string-equal))
                                     (cdr (assoc "CUSTOM_ID" props :test #'string-equal))
                                     (format nil "heading-~a"
                                             (subseq (sha256-hex (getf current-heading :title)) 0 12)))))
                 (setf (getf current-heading :stable-id) stable-id)
                 (unless (some (lambda (tag) (member tag exclusions :test #'string-equal))
                               (getf current-heading :tags))
                   (push current-heading headings)))
               (setf current-heading nil))))
      (dolist (raw-line lines)
        (let ((line (string-right-trim '(#\Return) raw-line))
              (trimmed (string-trim '(#\Space #\Tab #\Return) raw-line)))
          (cond
            ;; Never execute or parse code inside #+begin_src ... #+end_src blocks!
            ((re:scan "(?i)^#\\+begin_src\\b" trimmed)
             (setf in-src-block t))
            ((re:scan "(?i)^#\\+end_src\\b" trimmed)
             (setf in-src-block nil))
            (in-src-block nil)
            ;; Property drawer
            ((string-equal trimmed ":PROPERTIES:")
             (setf in-properties t))
            ((string-equal trimmed ":END:")
             (setf in-properties nil))
            ((and in-properties current-heading)
             (re:register-groups-bind (k v) ("^:([A-Za-z0-9_-]+):\\s*(.*)$" trimmed)
               (push (cons k (string-trim '(#\Space #\Tab) v))
                     (getf current-heading :properties))))
            ;; Org heading
            ((re:scan "^\\*+\\s+" line)
             (flush-heading)
             (re:register-groups-bind (stars rest-text) ("^(\\*+)\\s+(.*)$" line)
               (let ((todo nil)
                     (tags nil)
                     (title rest-text))
                 ;; Extract trailing :tag1:tag2:
                 (re:register-groups-bind (before tag-str) ("^(.*?)\\s+:([A-Za-z0-9_:@-]+):\\s*$" title)
                   (setf title (string-trim '(#\Space #\Tab) before)
                         tags (remove "" (uiop:split-string tag-str :separator '(#\:)) :test #'string=)))
                 ;; Extract leading TODO keyword (purely metadata, NEVER execution authority!)
                 (re:register-groups-bind (kw after) ("^(TODO|NEXT|WAITING|DONE|CANCELLED)\\s+(.*)$" title)
                   (setf todo kw title after))
                 (setf current-heading (list :level (length stars)
                                             :title title
                                             :todo todo
                                             :tags tags
                                             :source-path source-path
                                             :properties nil))
                 (when (and todo (member todo '("TODO" "NEXT" "WAITING") :test #'string=)
                            (not (some (lambda (tag) (member tag exclusions :test #'string-equal)) tags)))
                   (push (list :keyword todo :title title :authority nil) open-actions)))))
            (t
             ;; Extract Org links [[target][desc]] or [[target]] — skip excluded targets!
             (re:do-register-groups (target) ("\\[\\[([^\\]]+?)\\](?:\\[[^\\]]*\\])?\\]" line)
               (unless (org-path-excluded-p target exclusions)
                 (push (list :from (and current-heading (getf current-heading :title))
                             :target target)
                       links)))
             ;; Extract explicit source citations & corrections
             (re:register-groups-bind (cite) ("(?i)^(?:-\\s*)?Source:\\s*(.+)$" trimmed)
               (push cite citations))
             (re:register-groups-bind (corr) ("(?i)^(?:-\\s*)?Correction:\\s*(.+)$" trimmed)
               (push corr corrections))))))
      (flush-heading))
    (list :headings (nreverse headings)
          :links (nreverse links)
          :citations (nreverse citations)
          :corrections (nreverse corrections)
          :open-actions (nreverse open-actions))))

(defun import-org-parsed-into-kb (kb ctx parsed &key page-label source-id revision)
  "Import one parsed Org document into KB using content-hashed request IDs and secret scrubbing.
Returns plist (:headings :links :open-actions :citations :corrections :redacted :claims)."
  (let* ((page-slug (re:regex-replace-all "[^A-Za-z0-9._-]+" (or page-label source-id "page") "_"))
         (page-iri (format nil "urn:cl-ag:org:page:~a" page-slug))
         (headings-n 0)
         (links-n 0)
         (todos-n 0)
         (cites-n 0)
         (corrs-n 0)
         (redacted-n 0)
         (claims-n 0))
    (flet ((emit (prefix subj pred obj-str)
             (let ((clean (org-sanitize-text obj-str)))
               (if (not (org-text-safe-p clean))
                   (progn (when (and (stringp obj-str) (re:scan *org-secret-scanner* obj-str))
                            (incf redacted-n))
                          nil)
                   (let* ((req-id (org-content-request-id prefix subj pred clean source-id revision))
                          (rep (kb:client-request
                                kb
                                (list :v 1 :op :observe :request req-id
                                      :data (list :attempt "org-import"
                                                  :subject subj
                                                  :predicate pred
                                                  :object (list :literal clean :datatype "xsd:string")
                                                  :source source-id
                                                  :revision revision
                                                  :environment "org"
                                                  :at (iso-timestamp)))
                                ctx)))
                     (when (getf (getf rep :data) :claim)
                       (incf claims-n)
                       t))))))
      (dolist (h (getf parsed :headings))
        (let* ((props (getf h :properties))
               (explicit-id (or (cdr (assoc "ID" props :test #'string-equal))
                                (cdr (assoc "CUSTOM_ID" props :test #'string-equal))))
               (hid (if explicit-id
                        (format nil "urn:cl-ag:org:node:~a" explicit-id)
                        (format nil "urn:cl-ag:org:node:~a:~a" page-slug (getf h :stable-id)))))
          (when (emit "org-h" hid "org:heading" (getf h :title))
            (incf headings-n))
          (when (and (getf h :todo)
                     (member (getf h :todo) '("TODO" "NEXT" "WAITING") :test #'string=))
            (when (emit "org-todo" hid "org:openAction" (getf h :title))
              (incf todos-n)))))
      (dolist (lnk (getf parsed :links))
        (when (emit "org-lnk" page-iri "dcterms:references" (getf lnk :target))
          (incf links-n)))
      (dolist (cite (getf parsed :citations))
        (when (emit "org-cite" page-iri "dcterms:references" cite)
          (incf cites-n)))
      (dolist (corr (getf parsed :corrections))
        (when (emit "org-corr" page-iri "org:correction" corr)
          (incf corrs-n))))
    (list :headings headings-n :links links-n :open-actions todos-n
          :citations cites-n :corrections corrs-n :redacted redacted-n :claims claims-n)))

(defun import-org-directory (kb ctx root-dir &key (exclusions *default-org-exclusions*)
                                                  (source-id "org-wiki") (revision "v1"))
  "Traverse ROOT-DIR for .org files respecting EXCLUSIONS BEFORE traversal or file reads.
Uses content-hashed request IDs so repeated identical triples deduplicate cleanly.
Never writes back to Org files, never evaluates code blocks, never grants TODO execution authority."
  (let ((visited-files nil)
        (skipped-paths nil)
        (skipped-chats nil)
        (imported-claims 0)
        (headings-count 0)
        (open-actions-count 0)
        (redacted-count 0))
    (labels ((walk-dir (dir)
               (when (org-path-excluded-p dir exclusions)
                 (push (namestring dir) skipped-paths)
                 (return-from walk-dir))
               (dolist (entry (ignore-errors (uiop:subdirectories dir)))
                 (walk-dir entry))
               (dolist (file (ignore-errors (uiop:directory-files dir "*.org")))
                 (if (org-path-excluded-p file exclusions)
                     (push (namestring file) skipped-paths)
                     (let ((text (uiop:read-file-string file :external-format :utf-8)))
                       (if (search ":GPTEL_MODEL:" text)
                           (push (namestring file) skipped-chats)
                           (let* ((parsed (parse-org-text text :source-path (namestring file) :exclusions exclusions))
                                  (res (import-org-parsed-into-kb kb ctx parsed
                                                                  :page-label (file-namestring file)
                                                                  :source-id source-id
                                                                  :revision revision)))
                             (push (namestring file) visited-files)
                             (incf headings-count (getf res :headings))
                             (incf open-actions-count (getf res :open-actions))
                             (incf imported-claims (getf res :claims))
                             (incf redacted-count (getf res :redacted)))))))))
      (walk-dir (uiop:ensure-directory-pathname root-dir)))
    (list :files-visited (nreverse visited-files)
          :skipped-paths (nreverse skipped-paths)
          :skipped-chats (nreverse skipped-chats)
          :headings headings-count
          :open-actions open-actions-count
          :redacted redacted-count
          :claims-imported imported-claims)))

(defun import-org-git-repo (kb ctx repo-dir &key (exclusions *default-org-exclusions*)
                                                 (ref "HEAD"))
  "Import tracked *.org files at Git REF from REPO-DIR without reading uncommitted edits or untracked files.
Strictly enforces EXCLUSIONS before reading, skips :GPTEL_MODEL: saved LLM chats, scrubs secrets,
and deduplicates triples via content-hashed request IDs."
  (let* ((root (string-right-trim "/" (namestring repo-dir)))
         (rev (string-trim '(#\Space #\Tab #\Newline #\Return)
                           (nth-value 0 (uiop:run-program (list "git" "-C" root "rev-parse" ref) :output :string))))
         (tracked (remove "" (uiop:split-string
                              (nth-value 0 (uiop:run-program (list "git" "-C" root "ls-files" "*.org") :output :string))
                              :separator '(#\Newline))
                          :test #'string=))
         (visited nil)
         (skipped nil)
         (skipped-chats nil)
         (totals (list :headings 0 :links 0 :open-actions 0 :citations 0 :corrections 0 :redacted 0 :claims 0)))
    (dolist (rel tracked)
      (if (org-path-excluded-p rel exclusions)
          (push rel skipped)
          (let ((text (nth-value 0 (uiop:run-program (list "git" "-C" root "show" (format nil "~a:~a" ref rel)) :output :string))))
            (if (search ":GPTEL_MODEL:" text)
                (push rel skipped-chats)
                (let* ((parsed (parse-org-text text :source-path rel :exclusions exclusions))
                       (res (import-org-parsed-into-kb kb ctx parsed
                                                       :page-label rel
                                                       :source-id (format nil "org/~a" rel)
                                                       :revision rev)))
                  (push rel visited)
                  (dolist (k '(:headings :links :open-actions :citations :corrections :redacted :claims))
                    (incf (getf totals k) (getf res k))))))))
    (append (list :revision rev
                  :pages-imported (length visited)
                  :skipped-excluded (length skipped)
                  :skipped-chats (length skipped-chats))
            totals)))

(defun preview-org-publication (kb ctx &key (existing-org-text "") (title "Proposed KB Updates"))
  "Generate a reviewable Org-mode publication preview of visible KB claims with provenance citations,
deduplicated against EXISTING-ORG-TEXT. Never writes back to disk automatically!"
  (let ((items nil)
        (skipped-dups 0))
    (bt:with-lock-held ((kb:service-lock kb))
      (dolist (cid (reverse (kb:service-claim-order kb)))
        (let ((c (gethash cid (kb:service-claims kb))))
          (when (and c (not (getf c :retracted-p)) (not (getf c :withdrawn-p))
                     (kb:item-visible-p c ctx))
            (let* ((key-marker (format nil ":KB_CLAIM_ID: ~a" cid))
                   (line (format nil "** ~a ~a ~a~%:PROPERTIES:~%:KB_CLAIM_ID: ~a~%:SOURCE: ~a~%:REVISION: ~a~%:END:~%- Provenance: source=~a rev=~a env=~a standing=~a~%"
                                 (compact-term (getf c :subject))
                                 (compact-term (getf c :predicate))
                                 (let ((o (getf c :object)))
                                   (if (typed-literal-p o) (getf o :value) (compact-term (princ-to-string o))))
                                 cid
                                 (or (getf c :source) "")
                                 (or (getf c :revision) "")
                                 (or (getf c :source) "")
                                 (or (getf c :revision) "")
                                 (or (getf c :environment) "")
                                 (string-downcase (symbol-name (or (getf c :standing) :observed))))))
              (if (search key-marker existing-org-text)
                  (incf skipped-dups)
                  (push line items)))))))
    (let* ((ordered (nreverse items))
           (preview (with-output-to-string (out)
                      (format out "* ~a~%" title)
                      (dolist (entry ordered)
                        (write-string entry out)))))
      (list :preview preview
            :new-entries (length ordered)
            :deduplicated skipped-dups
            :written-p nil))))

;;; ============================================================================
;;; Item 3.1: llm-wiki replacement operations over the shared KB (Ingest/Query/Lint/Capture)
;;; ============================================================================

(defun kb-wiki-ingest (kb ctx &key title body source (subject-slug nil)
                                   (revision "v1") (environment "org")
                                   (supersedes nil) (todo nil))
  "Ingest a source note, citation, or Org entry into KB with revision, actor, timestamp,
and provenance. Never writes to ~/org automatically; rejects secrets and returns a
reviewable Org preview plus committed claim ID and revision."
  (let ((clean-title (org-sanitize-text title))
        (clean-source (org-sanitize-text (or source "manual"))))
    (unless (org-text-safe-p clean-title)
      (contract-fail :invalid "Wiki ingest rejected empty or credential-bearing title."))
    (unless (org-text-safe-p clean-source)
      (contract-fail :invalid "Wiki ingest rejected empty or credential-bearing source."))
    (when (and body (not (org-text-safe-p (org-sanitize-text body))))
      (contract-fail :invalid "Wiki ingest rejected credential-bearing body text."))
    (let* ((slug (or subject-slug
                     (format nil "entry-~a" (subseq (sha256-hex (format nil "~a|~a" clean-title clean-source)) 0 12))))
           (subj (format nil "urn:cl-ag:org:node:~a" slug))
           (req-id (org-content-request-id "wiki-in" subj "org:heading" clean-title clean-source revision))
           (rep (kb:client-request
                 kb
                 (list :v 1 :op :observe :request req-id
                       :data (list :attempt "wiki-ingest"
                                   :subject subj
                                   :predicate "org:heading"
                                   :object (list :literal clean-title :datatype "xsd:string")
                                   :source clean-source
                                   :revision revision
                                   :environment environment
                                   :at (iso-timestamp)))
                 ctx))
           (claim-id (getf (getf rep :data) :claim))
           (seq (getf rep :revision))
           (sup-claim nil)
           (todo-claim nil))
      (when (and body (plusp (length body)))
        (let ((clean-body (org-sanitize-text body)))
          (kb:client-request
           kb
           (list :v 1 :op :observe
                 :request (org-content-request-id "wiki-ref" subj "dcterms:references" clean-body clean-source revision)
                 :data (list :attempt "wiki-ingest"
                             :subject subj
                             :predicate "dcterms:references"
                             :object (list :literal clean-body :datatype "xsd:string")
                             :source clean-source
                             :revision revision
                             :environment environment
                             :at (iso-timestamp)))
           ctx)))
      (when (and (stringp supersedes) (plusp (length supersedes)))
        (let ((srep (kb:client-request
                     kb
                     (list :v 1 :op :observe
                           :request (org-content-request-id "wiki-sup" subj "prov:wasDerivedFrom" supersedes clean-source revision)
                           :data (list :attempt "wiki-ingest"
                                       :subject subj
                                       :predicate "prov:wasDerivedFrom"
                                       :object supersedes
                                       :source clean-source
                                       :revision revision
                                       :environment environment
                                       :at (iso-timestamp)))
                     ctx)))
          (setf sup-claim (getf (getf srep :data) :claim))))
      (when todo
        ;; Strictly informational metadata, NEVER execution authority!
        (let ((trep (kb:client-request
                     kb
                     (list :v 1 :op :observe
                           :request (org-content-request-id "wiki-todo" subj "org:openAction" clean-title clean-source revision)
                           :data (list :attempt "wiki-ingest"
                                       :subject subj
                                       :predicate "org:openAction"
                                       :object (list :literal clean-title :datatype "xsd:string")
                                       :source clean-source
                                       :revision revision
                                       :environment environment
                                       :at (iso-timestamp)))
                     ctx)))
          (setf todo-claim (getf (getf trep :data) :claim))))
      (list :claim-id claim-id
            :subject subj
            :revision seq
            :supersedes-claim sup-claim
            :todo-claim todo-claim
            :written-to-org-p nil
            :preview (format nil "** [~a] ~a~%:PROPERTIES:~%:KB_CLAIM_ID: ~a~%:SOURCE: ~a~%:END:~%~@[   ~a~%~]"
                             (iso-timestamp) clean-title (or claim-id "") clean-source body)))))

(defun kb-wiki-query (kb ctx &key (query "") (project nil) (predicate nil) (open-actions-only nil) (limit 50))
  "Search and browse visible KB wiki claims (replacing manual index.org lookup).
Matches QUERY case-insensitively across subject, object value, and source citation."
  (let* ((eff-pred (if open-actions-only "org:openAction" predicate))
         (rep (kb:client-request
               kb
               (list :v 1 :op :lookup
                     :request (format nil "wiki-q-~d" (get-universal-time))
                     :data (list :project project :predicate eff-pred :limit 200))
               ctx))
         (claims (getf (getf rep :data) :claims))
         (needle (string-downcase (string-trim '(#\Space #\Tab) (or query ""))))
         (matches nil))
    (dolist (c claims)
      (let* ((subj (or (getf c :subject) ""))
             (obj (let ((o (getf c :object)))
                    (if (and (listp o) (member :literal o)) (princ-to-string (getf o :literal)) (princ-to-string o))))
             (src (or (getf c :source) ""))
             (hay (string-downcase (format nil "~a ~a ~a" subj obj src))))
        (when (or (zerop (length needle)) (search needle hay))
          (push (list :id (getf c :id)
                      :subject subj
                      :predicate (getf c :predicate)
                      :value obj
                      :source src
                      :revision (getf c :revision)
                      :project (getf c :project)
                      :standing (getf c :standing))
                matches)
          (when (>= (length matches) limit)
            (return)))))
    (list :query query
          :revision (getf rep :revision)
          :count (length matches)
          :results (nreverse matches))))

(defun kb-wiki-lint (kb ctx)
  "Lint visible KB wiki claims for dangling file:*.org links, duplicate active triples,
integrity constraint violations, active disputes, and retracted claims."
  (let* ((rep (kb:client-request
               kb
               (list :v 1 :op :lookup
                     :request (format nil "wiki-lint-~d" (get-universal-time))
                     :data (list :include-retracted t :limit 2000))
               ctx))
         (claims (getf (getf rep :data) :claims))
         (active-pages (make-hash-table :test #'equal))
         (seen-triples (make-hash-table :test #'equal))
         (duplicates nil)
         (dangling nil)
         (retracted 0)
         (active 0)
         (disputes (if (typep kb 'kb:service)
                       (hash-table-count (kb:service-disputes kb))
                       (let ((st (ignore-errors
                                   (kb:client-request
                                    kb
                                    (list :v 1 :op :status
                                          :request (format nil "wiki-lint-st-~d" (get-universal-time)))
                                    ctx))))
                         (or (getf (getf st :data) :disputes-count) 0)))))
    ;; First collect all imported org/<page> names
    (dolist (c claims)
      (if (not (getf c :current))
          (incf retracted)
          (progn
            (incf active)
            (let ((src (or (getf c :source) "")))
              (when (uiop:string-prefix-p "org/" src)
                (setf (gethash (subseq src 4) active-pages) t))))))
    ;; Check duplicates and relative file:*.org links
    (dolist (c claims)
      (when (getf c :current)
        (let* ((obj (let ((o (getf c :object)))
                      (if (and (listp o) (member :literal o)) (princ-to-string (getf o :literal)) (princ-to-string o))))
               (tkey (list (getf c :subject) (getf c :predicate) obj
                           (getf c :project) (getf c :revision) (getf c :environment))))
          (if (gethash tkey seen-triples)
              (push (list :id (getf c :id) :source (getf c :source) :predicate (getf c :predicate) :value obj)
                    duplicates)
              (setf (gethash tkey seen-triples) t))
          (when (and (equal (getf c :predicate) "dcterms:references")
                     (uiop:string-prefix-p "file:" obj))
            (let* ((raw (subseq obj 5))
                   (sep (search "::" raw))
                   (fpath (if sep (subseq raw 0 sep) raw))
                   (src (or (getf c :source) ""))
                   (src-dir (when (uiop:string-prefix-p "org/" src)
                              (let* ((rel (subseq src 4))
                                     (slash (position #\/ rel :from-end t)))
                                (when slash (subseq rel 0 (1+ slash)))))))
              (when (uiop:string-suffix-p fpath ".org")
                (let ((norm (string-left-trim "./" fpath)))
                  (unless (or (gethash norm active-pages)
                              (and src-dir (gethash (concatenate 'string src-dir norm) active-pages)))
                    (push (list :source src :target fpath) dangling)))))))))
    (list :ok-p (and (null duplicates) (null dangling) (zerop disputes))
          :active-claims active
          :retracted-claims retracted
          :duplicate-triples (nreverse duplicates)
          :dangling-links (nreverse dangling)
          :disputes disputes)))

(defun kb-wiki-capture (kb ctx &key title note (source "emacs-capture") (todo nil) (project nil))
  "Route an Emacs or user knowledge capture into the KB (using PROJECT, CTX's project, or \"org-inbox\").
Never writes to ~/org and never converts a TODO into execution authority."
  (let* ((eff-project (or (and (stringp project) (plusp (length project)) project)
                          (and (stringp (getf ctx :project)) (plusp (length (getf ctx :project))) (getf ctx :project))
                          "org-inbox"))
         (inbox-ctx (kb:make-client-context
                     :actor (or (getf ctx :actor) "user")
                     :project eff-project
                     :domain (or (getf ctx :domain) "default")
                     :allowed-projects (adjoin eff-project (getf ctx :allowed-projects) :test #'string=)
                     :visibility (or (getf ctx :visibility) :domain)
                     :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                     :origin "emacs-capture")))
    (kb-wiki-ingest kb inbox-ctx
                    :title title
                    :body note
                    :source source
                    :environment "inbox"
                    :todo todo)))
