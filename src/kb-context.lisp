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
                          (item-visible-p w ctx))
                 (setf found t)))
             (kb-disputes kb))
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

(defun build-context-packet (kb ctx &key (max-tokens *default-context-token-target*)
                                         (blind-reviewer nil)
                                         (first-submission-done-p nil)
                                         (stale-p nil)
                                         (subject-filter nil))
  "Build a bounded, deduplicated selective context packet from KB under security context CTX.
Enforces:
  - Identical visibility & provider-disclosure rules (ITEM-VISIBLE-P) across all facts,
    derived conclusions, disputes, and cross-project items (disallowed domains omitted).
  - Default 512 estimated token cap, returning :MORE-IDS for truncated items.
  - Clear [DISPUTED] marking on disputed items.
  - Sections for applicable facts, work in progress, failed approaches, and disputes.
  - Blind reviewer mode (:BLIND-REVIEWER T): exposes measured facts (:OBSERVED) and sources
    while withholding peer conclusions (:INFERRED claims and peer attempt summaries) until
    FIRST-SUBMISSION-DONE-P is true!
  - Stale indicator when KB is offline/stale."
  (let* ((char-budget (* (max 32 max-tokens) 4))
         (withhold-peer-conclusions (and blind-reviewer (not first-submission-done-p)))
         (facts nil)
         (disputed nil)
         (failed nil)
         (wip nil)
         (seen-triples (make-hash-table :test #'equal))
         (included-ids nil)
         (more-ids nil)
         (seq 0))
    (bt:with-lock-held ((kb-lock kb))
      (setf seq (kb-seq kb))
      ;; Collect visible claims
      (dolist (cid (kb-claim-order kb))
        (let ((c (gethash cid (kb-claims kb))))
          (when (and c
                     (not (getf c :retracted-p))
                     (item-visible-p c ctx)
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
                 (when (item-visible-p att ctx)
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
               (kb-attempts kb)))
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
  "Check KB's change cursor since SINCE-SEQ and return a refreshed context packet only when
relevant visible changes occurred (or resync packet on cursor expiry)."
  (let* ((ch (kb-handle-request kb
                                (json-object "v" 1 "op" "changes"
                                             "request" (format nil "ctx-delta-~d-~d" since-seq (get-universal-time))
                                             "data" (json-object "since" since-seq "limit" 50))
                                ctx))
         (err-code (json-get ch "error" "code"))
         (events (json-get ch "data" "events")))
    (cond
      ((equal err-code "cursor_expired")
       (let ((pkt (build-context-packet kb ctx :max-tokens max-tokens
                                        :blind-reviewer blind-reviewer
                                        :first-submission-done-p first-submission-done-p)))
         (append pkt (list :resynced-p t :changed-p t))))
      ((and (vectorp events) (plusp (length events)))
       (let ((pkt (build-context-packet kb ctx :max-tokens max-tokens
                                        :blind-reviewer blind-reviewer
                                        :first-submission-done-p first-submission-done-p)))
         (append pkt (list :changed-p t :event-count (length events)))))
      (t
       (list :changed-p nil :seq (or (json-get ch "data" "latestSeq") since-seq))))))
