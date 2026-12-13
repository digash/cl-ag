(define-module (cl-ag packages lisp)
  #:use-module (guix packages)
  #:use-module (guix git-download)
  #:use-module (guix utils)
  #:use-module (guix build-system asdf)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (gnu packages lisp-check)
  #:use-module (gnu packages lisp-xyz))

(define-public sbcl-fset/no-tests
  (package
    (inherit sbcl-fset)
    (arguments
     (substitute-keyword-arguments (package-arguments sbcl-fset)
       ((#:tests? _ #t) #f)))))

(define-public sbcl-data-table
  (let ((commit "fe3a9e66e0105c97002ccb4ec6e82f606f54760b")
        (revision "0"))
    (package
      (name "sbcl-data-table")
      (version (git-version "0.1" revision commit))
      (source
       (origin
         (method git-fetch)
         (uri (git-reference
               (url "https://github.com/AccelerationNet/data-table")
               (commit commit)))
         (file-name (git-file-name "cl-data-table" version))
         (sha256 (base32 "1x64s3r2p28wgx7ffm205i90am2azfqkl6zlkrnjhppp82xan8yd"))))
      (build-system asdf-build-system/sbcl)
      (arguments '(#:asd-systems '("data-table")))
      (native-inputs (list sbcl-lisp-unit2))
      (inputs (list sbcl-alexandria sbcl-cl-interpol sbcl-iterate sbcl-symbol-munger))
      (home-page "https://github.com/AccelerationNet/data-table")
      (synopsis "Tabular data structure for Common Lisp")
      (description "data-table provides a two-dimensional table of rows and
named columns, with helpers to build and query it.")
      (license license:bsd-3))))

(define-public sbcl-cl-csv-data-table
  (package
    (inherit sbcl-cl-csv)
    (name "sbcl-cl-csv-data-table")
    (arguments
     (substitute-keyword-arguments (package-arguments sbcl-cl-csv)
       ((#:asd-systems _ ''()) ''("cl-csv-data-table"))))
    (inputs (modify-inputs (package-inputs sbcl-cl-csv)
              (append sbcl-cl-csv sbcl-data-table)))))
