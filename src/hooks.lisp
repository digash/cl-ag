;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *active-hooks* nil
  "List of active CLOS HOOK instances propagated dynamically across INVOKE calls.")

(defvar *tool-scope* nil
  "Optional scoped list of TOOL-SPEC instances overriding default tools inside WITH-AGENT-SCOPE.")

(defvar *active-attempt-budget* nil
  "Dynamically bound ATTEMPT-BUDGET active during an assigned INVOKE call, or NIL for ordinary sessions.")

(defvar *controller-kb* nil
  "Optional local KB:SERVICE or Unix socket path owned/used by the active controller.")

(defvar *controller-job-manager* nil
  "Optional JOB-MANAGER owned by the active controller for independent agent jobs.")

(defvar *invoke-depth* 0
  "Current recursion depth of nested INVOKE calls.")

(defstruct (hook-event (:conc-name hook-event-))
  "Event dispatched around invoke, llm-query, and tool-call spans."
  (span :invoke :type keyword)
  (stage :enter :type keyword)
  (data nil :type list)
  (iteration 0 :type integer)
  (depth 0 :type integer)
  (timestamp (get-universal-time) :type integer))

(defstruct (hook-effect (:conc-name hook-effect-))
  "Typed effect returned by a hook handler to steer agent execution."
  (kind :add-messages :type keyword)
  (payload nil))

(defclass hook () ()
  (:documentation "Base CLOS class for Jaz-style lifecycle hooks."))

(defgeneric on-event (hook event)
  (:documentation "Handle HOOK-EVENT and return a list of HOOK-EFFECT structs (or NIL)."))

(defmethod on-event ((hook hook) event)
  "Default no-op hook handler returning no effects."
  (declare (ignore hook event))
  nil)

(defun dispatch-hooks (span stage data &key (iteration 0) (depth *invoke-depth*))
  "Dispatch a HOOK-EVENT for SPAN/STAGE to *ACTIVE-HOOKS* and return collected effects."
  (let ((event (make-hook-event :span span :stage stage :data data
                                :iteration iteration :depth depth))
        (effects nil))
    (dolist (hook *active-hooks*)
      (let ((returned (on-event hook event)))
        (when returned
          (dolist (effect (if (listp returned) returned (list returned)))
            (when (hook-effect-p effect)
              (push effect effects))))))
    (nreverse effects)))

(defclass recursion-limit (hook)
  ((max-depth :initarg :max-depth :initform 3 :reader limit-max-depth))
  (:documentation "Hook capping recursive INVOKE nesting depth."))

(defmethod on-event ((limit recursion-limit) event)
  "Signal BUDGET-EXCEEDED when INVOKE enters deeper than MAX-DEPTH."
  (when (and (eq (hook-event-span event) :invoke)
             (eq (hook-event-stage event) :enter)
             (> (hook-event-depth event) (limit-max-depth limit)))
    (error 'budget-exceeded
           :format-control "Recursion limit exceeded (depth ~d > ~d)."
           :format-arguments (list (hook-event-depth event) (limit-max-depth limit))))
  nil)

(defclass return-type-hook (hook)
  ((type-spec :initarg :type-spec :initform t :reader return-type-spec)
   (parser :initarg :parser :initform nil :reader return-type-parser))
  (:documentation "Hook validating (and optionally parsing) INVOKE's final return value."))

(defmethod on-event ((hook return-type-hook) event)
  "Parse and type-check the final INVOKE result at :INVOKE :COMPLETE."
  (when (and (eq (hook-event-span event) :invoke)
             (eq (hook-event-stage event) :complete))
    (let* ((raw (getf (hook-event-data event) :result))
           (value (if (return-type-parser hook)
                      (funcall (return-type-parser hook) raw)
                      raw)))
      (unless (typep value (return-type-spec hook))
        (error 'cl-ag-error
               :format-control "Invoke result ~s does not satisfy return type ~s."
               :format-arguments (list value (return-type-spec hook))))
      (list (make-hook-effect :kind :modify-result :payload value)))))

(defclass trajectory-recorder (hook)
  ((path :initarg :path :reader recorder-path)
   (lock :initform (bt:make-lock "cl-ag-trajectory") :reader recorder-lock))
  (:documentation "Append-only S-expression trajectory logger for session audit and replay."))

(defmethod on-event ((rec trajectory-recorder) event)
  "Append one readable S-expression event record to RECORDER-PATH."
  (bt:with-lock-held ((recorder-lock rec))
    (let ((fs::*bypass-guards* t))
      (ensure-directories-exist (recorder-path rec))
      (with-open-file (out (recorder-path rec)
                           :direction :output
                           :if-exists :append
                           :if-does-not-exist :create
                           :external-format :utf-8)
        (let ((*print-pretty* nil)
              (*print-readably* nil))
          (prin1 (list :timestamp (iso-timestamp)
                       :span (hook-event-span event)
                       :stage (hook-event-stage event)
                       :iteration (hook-event-iteration event)
                       :depth (hook-event-depth event)
                       :data (hook-event-data event))
                 out)
          (terpri out)))))
  nil)

(defclass context-window-warning (hook)
  ((max-chars :initarg :max-chars :initform 240000 :reader warning-max-chars)
   (warned-p :initform nil :accessor warning-emitted-p))
  (:documentation "Hook injecting a concise warning once conversation size nears the context window."))

(defmethod on-event ((hook context-window-warning) event)
  "Emit an :ADD-MESSAGES effect once when total message characters exceed MAX-CHARS."
  (when (and (eq (hook-event-span event) :llm-query)
             (eq (hook-event-stage event) :enter)
             (not (warning-emitted-p hook)))
    (let* ((messages (getf (hook-event-data event) :messages))
           (chars (loop for msg in messages
                        sum (length (or (getf msg :content) "")))))
      (when (>= chars (warning-max-chars hook))
        (setf (warning-emitted-p hook) t)
        (list (make-hook-effect
               :kind :add-messages
               :payload (list (list :role :user
                                    :content "[Context window warning: summarize findings and wrap up concisely.]"))))))))

(defmacro with-agent-scope ((&key hooks tools llm approver) &body body)
  "Evaluate BODY with dynamically scoped hooks, tools, LLM, and approver.
Propagates automatically to nested INVOKE calls."
  (let ((hooks-var (gensym "HOOKS")))
    `(let* ((,hooks-var (append ,hooks *active-hooks*))
            (*active-hooks* (remove-duplicates ,hooks-var :test #'eq))
            (*tool-scope* ,(if tools tools '*tool-scope*))
            (*llm-backend* ,(if llm llm '*llm-backend*))
            (*approver* ,(if approver approver '*approver*)))
       ,@body)))
