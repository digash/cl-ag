;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket I2: Org-mode knowledge adapter (synthetic-first, read-only, preview)
;;; ============================================================================

(defparameter *default-org-exclusions*
  '("private" "secrets" "journal" "personal" ".git" "archive")
  "Default directory/file/tag exclusions respected BEFORE traversal or link following.")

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

(defun import-org-directory (kb ctx root-dir &key (exclusions *default-org-exclusions*)
                                                  (source-id "org-wiki") (revision "v1"))
  "Traverse ROOT-DIR for .org files respecting EXCLUSIONS BEFORE traversal or file reads.
Imports stable headings, citations, links, corrections, and informational open actions into KB.
Never writes back to Org files, never evaluates code blocks, never grants TODO execution authority."
  (let ((visited-files nil)
        (skipped-paths nil)
        (imported-claims 0)
        (headings-count 0)
        (open-actions-count 0))
    (labels ((walk-dir (dir)
               (when (org-path-excluded-p dir exclusions)
                 (push (namestring dir) skipped-paths)
                 (return-from walk-dir))
               (dolist (entry (ignore-errors (uiop:subdirectories dir)))
                 (walk-dir entry))
               (dolist (file (ignore-errors (uiop:directory-files dir "*.org")))
                 (if (org-path-excluded-p file exclusions)
                     (push (namestring file) skipped-paths)
                     (let* ((text (uiop:read-file-string file :external-format :utf-8))
                            (parsed (parse-org-text text :source-path (namestring file) :exclusions exclusions)))
                       (push (namestring file) visited-files)
                       (dolist (h (getf parsed :headings))
                         (incf headings-count)
                         (let* ((hid (format nil "urn:cl-ag:org:node:~a" (getf h :stable-id)))
                                (req-id (format nil "org-h-~a-~a" (getf h :stable-id) revision)))
                           (kb-handle-request
                            kb
                            (json-object "v" 1 "op" "observe" "request" req-id
                                         "data" (json-object "attempt" "org-import"
                                                             "subject" hid
                                                             "predicate" "org:heading"
                                                             "object" (json-object "literal" (getf h :title)
                                                                                   "datatype" "xsd:string")
                                                             "source" source-id
                                                             "revision" revision
                                                             "environment" "org"
                                                             "at" (iso-timestamp)))
                            ctx)
                           (incf imported-claims)
                           (when (and (getf h :todo)
                                      (member (getf h :todo) '("TODO" "NEXT" "WAITING") :test #'string=))
                             (incf open-actions-count)
                             ;; Strictly informational metadata, never execution authority!
                             (kb-handle-request
                              kb
                              (json-object "v" 1 "op" "observe"
                                           "request" (format nil "org-todo-~a-~a" (getf h :stable-id) revision)
                                           "data" (json-object "attempt" "org-import"
                                                               "subject" hid
                                                               "predicate" "org:openAction"
                                                               "object" (json-object "literal" (getf h :title)
                                                                                     "datatype" "xsd:string")
                                                               "source" source-id
                                                               "revision" revision
                                                               "environment" "org"
                                                               "at" (iso-timestamp)))
                              ctx))))
                       (dolist (lnk (getf parsed :links))
                         (let ((req-id (format nil "org-lnk-~a"
                                               (subseq (sha256-hex (format nil "~a|~a"
                                                                           (or (getf lnk :from) "")
                                                                           (getf lnk :target)))
                                                       0 16))))
                           (kb-handle-request
                            kb
                            (json-object "v" 1 "op" "observe" "request" req-id
                                         "data" (json-object "attempt" "org-import"
                                                             "subject" (format nil "urn:cl-ag:org:page:~a"
                                                                               (subseq (sha256-hex (or (getf lnk :from) (namestring file))) 0 12))
                                                             "predicate" "dcterms:references"
                                                             "object" (json-object "literal" (getf lnk :target)
                                                                                   "datatype" "xsd:string")
                                                             "source" source-id
                                                             "revision" revision
                                                             "environment" "org"
                                                             "at" (iso-timestamp)))
                            ctx)
                           (incf imported-claims)))
                       (dolist (corr (getf parsed :corrections))
                         (let ((req-id (format nil "org-corr-~a" (subseq (sha256-hex corr) 0 16))))
                           (kb-handle-request
                            kb
                            (json-object "v" 1 "op" "observe" "request" req-id
                                         "data" (json-object "attempt" "org-import"
                                                             "subject" (format nil "urn:cl-ag:org:corr:~a"
                                                                               (subseq (sha256-hex corr) 0 12))
                                                             "predicate" "org:correction"
                                                             "object" (json-object "literal" corr "datatype" "xsd:string")
                                                             "source" source-id
                                                             "revision" revision
                                                             "environment" "org"
                                                             "at" (iso-timestamp)))
                            ctx)
                           (incf imported-claims))))))))
      (walk-dir (uiop:ensure-directory-pathname root-dir)))
    (list :files-visited (nreverse visited-files)
          :skipped-paths (nreverse skipped-paths)
          :headings headings-count
          :open-actions open-actions-count
          :claims-imported imported-claims)))

(defun preview-org-publication (kb ctx &key (existing-org-text "") (title "Proposed KB Updates"))
  "Generate a reviewable Org-mode publication preview of visible KB claims with provenance citations,
deduplicated against EXISTING-ORG-TEXT. Never writes back to disk automatically!"
  (let ((items nil)
        (skipped-dups 0))
    (bt:with-lock-held ((kb-lock kb))
      (dolist (cid (reverse (kb-claim-order kb)))
        (let ((c (gethash cid (kb-claims kb))))
          (when (and c (not (getf c :retracted-p)) (not (getf c :withdrawn-p))
                     (item-visible-p c ctx))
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
