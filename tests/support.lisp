(require :asdf)

(defpackage :test-support
  (:use :cl)
  (:export #:with-scratch-directory #:write-text)
  (:documentation "Temporary files for the offline agent and worker tests."))

(in-package :test-support)

(defun make-scratch-directory ()
  "Create and return a new, empty directory under /tmp."
  (loop with random-state = (make-random-state t)
        for directory = (format nil "/tmp/test-~36r/" (random (expt 36 8) random-state))
        when (nth-value 1 (ensure-directories-exist directory))
          return (pathname directory)))

(defmacro with-scratch-directory ((var) &body body)
  "Evaluate BODY with VAR bound to a new, empty directory, deleted with its
contents afterwards.  VAR may be a special variable."
  `(let ((,var (make-scratch-directory)))
     (unwind-protect (progn ,@body)
       (uiop:delete-directory-tree ,var :validate t :if-does-not-exist :ignore))))

(defun write-text (path text)
  "Write TEXT to PATH, creating its directories, and return PATH."
  (with-open-file (out (ensure-directories-exist path) :direction :output :if-exists :supersede)
    (write-string text out))
  path)
