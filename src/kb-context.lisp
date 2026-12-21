;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket I3: Bounded, selective, disclosure-enforced context delivery (512 tok)
;;; ============================================================================

(defparameter *default-context-token-target* 512
  "Default target budget in estimated tokens (4 chars/token) for selective KB context packets.")

(defun estimate-string-tokens (text)
  "Estimate token count of TEXT using the 4-characters-per-token heuristic."
  (ceiling (length (or text "")) 4))

(defun claim-disputed-p (kb claim-id ctx)
  "Return T when CLAIM-ID participates in any visible dispute witness in KB."
  (let ((found nil))
    (maphash (lambda (wid w)
               (declare (ignore wid))
               (when (and (member claim-id (getf w :claims) :test #'string=)
                          (kb:item-visible-p w ctx))
                 (setf found t)))
             (kb:service-disputes kb))
    found))

(defun format-context-claim-line (c disputed-p)
  "Format one compact, deduplicated fact line for context injection."
  (let* ((subj (compact-term (getf c :subject)))
         (pred (compact-term (getf c :predicate)))
         (obj (let ((o (getf c :object)))
                (if (typed-literal-p o)
                    (princ-to-string (getf o :value))
                    (compact-term (princ-to-string o)))))
         (rev (or (getf c :revision) ""))
         (env (or (getf c :environment) ""))
         (src (or (getf c :source) "")))
    (format nil "[~a]~:[~; [DISPUTED]~] ~a ~a ~a (rev=~a env=~a src=~a)"
            (getf c :id) disputed-p subj pred obj rev env src)))

(defun build-context-packet-from-socket (socket-path ctx &key (max-tokens *default-context-token-target*)
                                                              (blind-reviewer nil)
                                                              (first-submission-done-p nil)
                                                              (subject-filter nil)
                                                              (since-seq nil)
                                                              (scopes nil))
  "Build a bounded 512-token selective context packet over a remote KB Unix socket.
When SINCE-SEQ is an integer, only claims with :SEQ > SINCE-SEQ are included."
  (let* ((char-budget (* (max 32 max-tokens) 4))
         (withhold-peer-conclusions (and blind-reviewer (not first-submission-done-p)))
         (lu (kb:client-request socket-path
                                (list :v 1 :op :lookup
                                      :request (format nil "ctx-lu-~d" (get-universal-time))
                                      :data (list :for-provider (not (null (getf ctx :for-provider)))
                                                  :limit 100))
                                ctx))
         (st (kb:client-request socket-path
                                (list :v 1 :op :status
                                      :request (format nil "ctx-st-~d" (get-universal-time)))
                                ctx)))
    (when (or (getf lu :error) (getf st :error))
      (return-from build-context-packet-from-socket
        (list :text "" :seq 0 :estimated-tokens 0 :max-tokens max-tokens
              :included-ids nil :more-ids nil :stale-p t
              :blind-reviewer (not (null withhold-peer-conclusions)))))
    (let* ((seq (or (getf (getf st :data) :seq) 0))
           (claims (getf (getf lu :data) :claims))
           (attempts (getf (getf st :data) :attempts))
           (knowledge-index (when (and scopes (null since-seq))
                              (kb-render-index-entries socket-path ctx scopes)))
           (facts nil)
           (failed nil)
           (wip nil)
           (included-ids nil)
           (more-ids nil)
           (out (make-string-output-stream))
           (used-chars 0))
      (dolist (c claims)
        (when (and (getf c :current)
                   (not (knowledge-predicate-p (getf c :predicate)))
                   (or (null since-seq) (> (or (getf c :seq) 0) since-seq))
                   (or (null subject-filter) (search subject-filter (or (getf c :subject) "")))
                   (not (and withhold-peer-conclusions (eq (getf c :standing) :inferred))))
          (let* ((obj (let ((o (getf c :object)))
                        (if (and (listp o) (member :literal o)) (princ-to-string (getf o :literal)) (princ-to-string o))))
                 (line (format nil "[~a] ~a ~a ~a (rev=~a env=~a src=~a)"
                               (getf c :id) (getf c :subject) (getf c :predicate) obj
                               (or (getf c :revision) "") (or (getf c :environment) "") (or (getf c :source) ""))))
            (if (equal obj "earl:failed")
                (push (cons (getf c :id) line) failed)
                (push (cons (getf c :id) line) facts)))))
      (unless since-seq
        (dolist (att attempts)
          (when (eq (getf att :status) :active)
            (push (cons (getf att :attempt)
                        (format nil "[WIP ~a] work=~a owner=~a check=~a"
                                (getf att :attempt) (getf att :work-id) (getf att :owner) (or (getf att :check) "")))
                  wip))))
      (flet ((emit-line (line)
               (let ((len (1+ (length line))))
                 (when (<= (+ used-chars len) char-budget)
                   (write-line line out)
                   (incf used-chars len)
                   t))))
        (dolist (section (list (cons "Failed approaches:" (nreverse failed))
                               (cons "Work in progress:" (nreverse wip))
                               (cons "Knowledge index:" knowledge-index)
                               (cons "Facts:" (nreverse facts))))
          (when (cdr section)
            (emit-line (car section))
            (dolist (pair (cdr section))
              (if (emit-line (cdr pair))
                  (push (car pair) included-ids)
                  (push (car pair) more-ids))))))
      (let ((text (get-output-stream-string out)))
        (list :text text :seq seq :estimated-tokens (estimate-string-tokens text)
              :max-tokens max-tokens :included-ids (nreverse included-ids)
              :more-ids (nreverse more-ids) :stale-p nil
              :blind-reviewer (not (null withhold-peer-conclusions)))))))

(defun build-context-packet (kb ctx &key (max-tokens *default-context-token-target*)
                                         (blind-reviewer nil)
                                         (first-submission-done-p nil)
                                         (stale-p nil)
                                         (subject-filter nil)
                                         (since-seq nil)
                                         (scopes nil))
  "Build a bounded, deduplicated selective context packet from KB under security context CTX.
Works over both an in-process KB:SERVICE and a Unix socket path string.
When SINCE-SEQ is an integer, only claims/attempts newer than SINCE-SEQ are included."
  (when (stringp kb)
    (return-from build-context-packet
      (build-context-packet-from-socket kb ctx
                                        :max-tokens max-tokens
                                        :blind-reviewer blind-reviewer
                                        :first-submission-done-p first-submission-done-p
                                        :subject-filter subject-filter
                                        :since-seq since-seq
                                        :scopes scopes)))
  (let* ((char-budget (* (max 32 max-tokens) 4))
         (withhold-peer-conclusions (and blind-reviewer (not first-submission-done-p)))
         (knowledge-index (when (and scopes (null since-seq))
                            (kb-render-index-entries kb ctx scopes)))
         (facts nil)
         (disputed nil)
         (failed nil)
         (wip nil)
         (seen-triples (make-hash-table :test #'equal))
         (included-ids nil)
         (more-ids nil)
         (seq 0))
    (bt:with-lock-held ((kb:service-lock kb))
      (setf seq (kb:service-seq kb))
      (dolist (cid (kb:service-claim-order kb))
        (let ((c (gethash cid (kb:service-claims kb))))
          (when (and c
                     (not (getf c :retracted-p))
                     (not (knowledge-predicate-p (getf c :predicate)))
                     (kb:item-visible-p c ctx)
                     (or (null since-seq) (> (or (getf c :seq) 0) since-seq))
                     (or (null subject-filter)
                         (search subject-filter (getf c :subject))))
            ;; Blind reviewer withholds peer inferred conclusions until first submission!
            (unless (and withhold-peer-conclusions
                         (eq (getf c :standing) :inferred))
              (let* ((tkey (list (getf c :subject) (getf c :predicate) (getf c :object)
                                 (getf c :revision) (getf c :environment)))
                     (is-disp (claim-disputed-p kb cid ctx))
                     (is-fail (equal (getf c :object) (expand-term "earl:failed"))))
                (unless (gethash tkey seen-triples)
                  (setf (gethash tkey seen-triples) t)
                  (let ((line (format-context-claim-line c is-disp)))
                    (cond
                      (is-disp (push (cons cid line) disputed))
                      (is-fail (push (cons cid line) failed))
                      (t       (push (cons cid line) facts))))))))))
      ;; Collect visible attempts: work in progress + failed approaches
      (maphash (lambda (aid att)
                 (declare (ignore aid))
                 (when (and (kb:item-visible-p att ctx)
                            (or (null since-seq) (> (or (getf att :seq) 0) since-seq)))
                   (case (getf att :status)
                     (:active
                      (push (cons (getf att :id)
                                  (format nil "[WIP ~a] work=~a owner=~a check=~a"
                                          (getf att :id) (getf att :work-id)
                                          (getf att :owner) (or (getf att :check) "")))
                            wip))
                     ((:failed :exhausted :cancelled)
                      (unless withhold-peer-conclusions
                        (push (cons (getf att :id)
                                    (format nil "[FAILED ~a] work=~a status=~a truth=~a"
                                            (getf att :id) (getf att :work-id)
                                            (string-downcase (symbol-name (getf att :status)))
                                            (or (getf att :hypothesis-truth) "open")))
                              failed)))
                     (:completed
                      ;; Blind reviewer hides peer conclusion summaries until first submission
                      (when (and (not withhold-peer-conclusions)
                                 (string= (or (getf att :hypothesis-truth) "") "refuted"))
                        (push (cons (getf att :id)
                                    (format nil "[REFUTED ~a] work=~a summary=~a"
                                            (getf att :id) (getf att :work-id)
                                            (single-line-preview (or (getf att :result) "") 64)))
                              failed))))))
               (kb:service-attempts kb)))
    ;; Assemble bounded packet strictly within char-budget, prioritizing disputes -> failed -> wip -> facts
    (let ((out (make-string-output-stream))
          (used-chars 0))
      (flet ((emit-line (line)
               (let ((len (1+ (length line))))
                 (when (<= (+ used-chars len) char-budget)
                   (write-line line out)
                   (incf used-chars len)
                   t))))
        (when stale-p
          (emit-line "[STALE VIEW: KB offline; read-only cached context]"))
        (when withhold-peer-conclusions
          (emit-line "[BLIND REVIEW: measurements & sources only; peer conclusions withheld]"))
        (dolist (section (list (cons "Disputed:" (nreverse disputed))
                               (cons "Failed approaches:" (nreverse failed))
                               (cons "Work in progress:" (nreverse wip))
                               (cons "Knowledge index:" knowledge-index)
                               (cons "Facts:" (nreverse facts))))
          (when (cdr section)
            (emit-line (car section))
            (dolist (pair (cdr section))
              (if (emit-line (cdr pair))
                  (push (car pair) included-ids)
                  (push (car pair) more-ids))))))
      (let* ((text (get-output-stream-string out))
             (est-tokens (estimate-string-tokens text)))
        (list :text text
              :seq seq
              :estimated-tokens est-tokens
              :max-tokens max-tokens
              :included-ids (nreverse included-ids)
              :more-ids (nreverse more-ids)
              :stale-p (not (null stale-p))
              :blind-reviewer (not (null withhold-peer-conclusions)))))))

(defun context-delta-since (kb ctx since-seq &key (max-tokens *default-context-token-target*)
                                                  blind-reviewer first-submission-done-p)
  "Check KB's change cursor since SINCE-SEQ (in-process or over kb.sock) and return a refreshed
context packet only when relevant visible changes occurred (or resync packet on cursor expiry)."
  (let* ((ch (kb:client-request
              kb
              (list :v 1 :op :changes
                    :request (format nil "ctx-delta-~d-~d" since-seq (get-universal-time))
                    :data (list :since since-seq :limit 50
                                :for-provider (not (null (getf ctx :for-provider)))))
              ctx))
         (err-code (getf (getf ch :error) :code))
         (events (getf (getf ch :data) :events)))
    (cond
      ((eq err-code :unavailable)
       (list :changed-p nil :stale-p t :seq since-seq))
      ((eq err-code :cursor-expired)
       (let ((pkt (build-context-packet kb ctx :max-tokens max-tokens
                                        :blind-reviewer blind-reviewer
                                        :first-submission-done-p first-submission-done-p)))
         (append pkt (list :resynced-p t :changed-p t))))
      ((plusp (length events))
       (let ((pkt (build-context-packet kb ctx :max-tokens max-tokens
                                        :blind-reviewer blind-reviewer
                                        :first-submission-done-p first-submission-done-p
                                        :since-seq since-seq)))
         (append pkt (list :changed-p t :event-count (length events)))))
      (t
       (list :changed-p nil :seq (or (getf (getf ch :data) :latest-seq) since-seq))))))

(defun session-kb-provider-context (kb cwd)
  "Build the strict :FOR-PROVIDER T context for auto-injecting selective KB context into a session.
Excludes local-only org-wiki claims (which remain accessible only on demand via the llm-wiki skill)."
  (let ((project (or (and cwd (car (last (pathname-directory (uiop:ensure-directory-pathname cwd)))))
                     "default")))
    (kb:make-client-context :actor (or *session-id* "session")
                            :project project
                            :domain (kb:service-domain-of kb)
                            :allowed-projects (list project "instructions" "default")
                            :visibility :project
                            :provider-disclosable t
                            :for-provider t
                            :origin "session-context")))

(defun session-kb-context-snippet (cwd &key (kb *controller-kb*) (max-tokens *default-context-token-target*))
  "Return (VALUES SNIPPET SEQ) for turn-0 system prompt injection, or (VALUES NIL 0) when KB is
inactive, offline, or has no provider-disclosable facts for CWD.
Strictly enforces :FOR-PROVIDER T so local-only org-wiki notes are never auto-injected."
  (when kb
    (let* ((ctx (session-kb-provider-context kb cwd))
           (scopes (list (cwd-project-scope cwd) "global"))
           (pkt (ignore-errors (build-context-packet kb ctx :max-tokens max-tokens :scopes scopes)))
           (text (and pkt (string-trim '(#\Space #\Tab #\Newline #\Return) (or (getf pkt :text) ""))))
           (seq (or (and pkt (getf pkt :seq)) 0)))
      (if (and text (plusp (length text)) (not (getf pkt :stale-p)))
          (values (format nil "<kb_context seq=\"~d\" more_ids=\"~d\">~%~a~%</kb_context>"
                          seq (length (getf pkt :more-ids)) text)
                  seq)
          (values nil seq)))))

(defclass kb-context-delta-hook (hook)
  ((kb :initarg :kb :reader delta-hook-kb)
   (cwd :initarg :cwd :reader delta-hook-cwd)
   (last-seq :initarg :last-seq :initform 0 :accessor delta-hook-last-seq)
   (max-tokens :initarg :max-tokens :initform *default-context-token-target* :reader delta-hook-max-tokens))
  (:documentation "Hook checking KB's change cursor before subsequent LLM turns and injecting a
bounded <kb_delta> message ONLY when new provider-disclosable facts arrived (preserving prompt caching)."))

(defmethod on-event ((hook kb-context-delta-hook) event)
  (when (and (eq (hook-event-span event) :llm-query)
             (eq (hook-event-stage event) :enter)
             (plusp (hook-event-iteration event))
             (delta-hook-kb hook))
    (let* ((kb (delta-hook-kb hook))
           (ctx (session-kb-provider-context kb (delta-hook-cwd hook)))
           (delta (ignore-errors
                    (context-delta-since kb ctx (delta-hook-last-seq hook)
                                         :max-tokens (delta-hook-max-tokens hook)))))
      (when (and delta (getf delta :changed-p))
        (let ((new-seq (or (getf delta :seq) (delta-hook-last-seq hook)))
              (text (string-trim '(#\Space #\Tab #\Newline #\Return) (or (getf delta :text) ""))))
          (setf (delta-hook-last-seq hook) new-seq)
          (when (plusp (length text))
            (list (make-hook-effect
                   :kind :add-messages
                   :payload (list (list :role :user
                                        :content (format nil "<kb_delta seq=\"~d\">~%~a~%</kb_delta>"
                                                         new-seq text)))))))))))
