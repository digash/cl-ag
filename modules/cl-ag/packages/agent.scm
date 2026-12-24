(define-module (cl-ag packages agent)
  #:use-module (cl-ag packages lisp)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (guix packages)
  #:use-module (guix gexp)
  #:use-module (guix build-system gnu)
  #:use-module (gnu packages lisp)
  #:use-module (gnu packages lisp-xyz)
  #:use-module (gnu packages tls)
  #:export (make-cl-ag))

(define %root
  (canonicalize-path
   (string-append (dirname (search-path %load-path "cl-ag/packages/agent.scm"))
                  "/../../..")))

(define* (make-cl-ag #:optional extension)
  "Load optional site Lisp EXTENSION before saving the cl-ag executable."
  (package
    (name "cl-ag")
    (version "0.2.0")
    (source
     (local-file %root "cl-ag-source" #:recursive? #t
                 #:select? (lambda (file stat)
                             (or (string=? file %root)
                                 (string=? file (string-append %root "/cl-ag.asd"))
                                 (string=? file (string-append %root "/src"))
                                 (string-prefix? (string-append %root "/src/") file)))))
    (build-system gnu-build-system)
    (arguments
     (list
      #:strip-binaries? #f
      #:phases
      #~(modify-phases %standard-phases
          (delete 'configure)
          (replace 'build
            (lambda* (#:key source #:allow-other-keys)
              (setenv "HOME" "/tmp")
              (invoke "sbcl"
                      "--dynamic-space-size" "2048"
                      "--no-userinit"
                      "--non-interactive"
                      "--eval" "(require :asdf)"
                      "--eval" "(asdf:load-asd (truename \"cl-ag.asd\"))"
                      "--eval" "(asdf:load-system :cl-ag)"
                      "--eval" (string-append
                                "(setf cl-ag-worker:*source-directory* (coerce \""
                                source "\" 'simple-base-string))")
                      #$@(if extension (list "--load" extension) '())
                      "--eval" "(sb-ext:save-lisp-and-die \"cl-ag\"
                                 :executable t :toplevel #'cl-ag:main
                                 :save-runtime-options t)")))
          (replace 'check
            (lambda* (#:key tests? #:allow-other-keys)
              (when tests?
                (let ((old-path (getenv "PATH")))
                  (dynamic-wind
                    (lambda () (setenv "PATH" ""))
                    (lambda ()
                      (invoke "./cl-ag" "--self-test")
                      (invoke "./cl-ag" "--worker" "--self-test"))
                    (lambda () (setenv "PATH" old-path)))))))
          (replace 'install
            (lambda _
              (install-file "cl-ag" (string-append #$output "/bin")))))))
    (native-inputs (list sbcl))
    (inputs (list sbcl-access
                  sbcl-alexandria
                  sbcl-archive
                  sbcl-arrow-macros
                  sbcl-bordeaux-threads
                  sbcl-chipz
                  sbcl-cl-base64
                  sbcl-cl-csv-data-table
                  sbcl-cl-csv
                  sbcl-cl-json-pointer
                  sbcl-cl-ppcre
                  sbcl-cl-ppcre-unicode
                  sbcl-cl-sqlite
                  sbcl-cl-str
                  sbcl-cl-yaml
                  sbcl-clss
                  sbcl-data-table
                  sbcl-dexador
                  sbcl-flexi-streams
                  sbcl-diff
                  sbcl-dissect
                  sbcl-file-attributes
                  sbcl-file-notify
                  sbcl-fset/no-tests
                  sbcl-ironclad
                  sbcl-jzon
                  sbcl-local-time
                  sbcl-lparallel
                  sbcl-lquery
                  sbcl-metabang-bind
                  sbcl-mmap
                  sbcl-parse-number
                  sbcl-pathname-utils
                  sbcl-periods
                  sbcl-plump
                  sbcl-pngload
                  sbcl-quri
                  sbcl-repl-utilities
                  sbcl-salza2
                  sbcl-serapeum
                  sbcl-slynk
                  sbcl-sxql
                  sbcl-trivia
                  sbcl-trivial-do
                  sbcl-trivial-gray-streams
                  sbcl-vivace-graph
                  sbcl-zip
                  openssl))
    (home-page "https://github.com/digash/cl-ag")
    (synopsis "Common Lisp coding agent with a native ACP server")
    (description "CL-AG provides an interactive coding assistant and an Agent
Client Protocol server.  It uses structured file tools and an isolated SBCL
evaluator, runs host programs through a judged host exit, and streams model
responses.")
    (license license:bsd-3)))

(define-public cl-ag (make-cl-ag))
