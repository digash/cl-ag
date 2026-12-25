(define-module (cl-ag packages lisp)
  #:use-module (guix packages)
  #:use-module (guix git-download)
  #:use-module (guix gexp)
  #:use-module (guix utils)
  #:use-module (guix build-system asdf)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (gnu packages geo)
  #:use-module (gnu packages graphviz)
  #:use-module (gnu packages lisp-check)
  #:use-module (gnu packages lisp-xyz)
  #:use-module (gnu packages tls))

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

(define-public sbcl-cl-temporal-extent
  (package
    (name "sbcl-cl-temporal-extent")
    (version "0.5.0")
    (source
     (origin
       (method git-fetch)
       (uri (git-reference
             (url "https://github.com/kraison/cl-temporal-extent")
             (commit (string-append "v" version))))
       (file-name (git-file-name "cl-temporal-extent" version))
       (sha256 (base32 "0pqzm14i34r82x8p3ff5c0gqsn1q2j9m0nlg4cfcm8kmn474nad9"))))
    (build-system asdf-build-system/sbcl)
    (native-inputs (list sbcl-fiveam))
    (inputs (list sbcl-local-time))
    (home-page "https://github.com/kraison/cl-temporal-extent")
    (synopsis "Temporal extents with imprecise bounds for Common Lisp")
    (description "cl-temporal-extent represents spans of time whose start and
end are bounds, earliest and latest instants, so imprecise and open-ended
extents are first-class.")
    (license license:expat)))

(define-public cl-cl-temporal-extent
  (sbcl-package->cl-source-package sbcl-cl-temporal-extent))

(define sbcl-fiveam-1.4.3
  (package
    (inherit sbcl-fiveam)
    (version "1.4.3")
    (source
     (origin
       (method git-fetch)
       (uri (git-reference
             (url "https://github.com/lispci/fiveam")
             (commit (string-append "v" version))))
       (file-name (git-file-name "fiveam" version))
       (sha256 (base32 "12h6zr8sam3m5dnbmfvhdc771mxngjx21dkszmlaiwj9nyknv09p"))))))

(define-public sbcl-vivace-graph
  (package
    (name "sbcl-vivace-graph")
    (version "5.3.1")
    (source
     (origin
       (method git-fetch)
       (uri (git-reference
             (url "https://github.com/kraison/vivace-graph-v3")
             (commit (string-append "v" version))))
       (file-name (git-file-name "cl-vivace-graph" version))
       (sha256 (base32 "1147zbsijxvy6485aixrwwdv66yb1gz46w0yw2ln3x5n04cq01yw"))
       (patches (list (local-file "patches/vivace-graph-peer-tombstone.patch")))))
    (build-system asdf-build-system/sbcl)
    (arguments
     (list
      #:asd-systems ''("graph-db" "graph-db/core" "graph-db/replication"
                       "graph-db/query" "graph-db/spacetime" "graph-db/rules"
                       "graph-db/algorithms" "graph-db/algorithms-io"
                       "graph-db/geos" "graph-db/gui" "graph-db/profiler"
                       "graph-db/perf-test" "graph-db/test-scratch")
      #:phases
      #~(modify-phases %standard-phases
          (add-after 'unpack 'fix-paths
            (lambda* (#:key inputs #:allow-other-keys)
              (substitute* "geos/geos-ffi.lisp"
                (("\\(:unix \\(:or \"libgeos_c.so.1\"")
                 (string-append "(:unix (:or \""
                                (search-input-file inputs "/lib/libgeos_c.so.1")
                                "\" \"libgeos_c.so.1\"")))
              (substitute* "algorithms/io.lisp"
                (("\\(uiop:run-program \\(list program")
                 (string-append "(uiop:run-program (list (concatenate 'string \""
                                (dirname (search-input-file inputs "/bin/dot"))
                                "/\" program)")))
              (substitute* "rest.lisp"
                (("\\(list \"openssl\" \"passwd\"")
                 (string-append "(list \""
                                (search-input-file inputs "/bin/openssl")
                                "\" \"passwd\"")))))
          (add-after 'configure 'select-fiveam
            (lambda _
              (for-each
               (lambda (directory)
                 (let* ((relative (string-append "/etc/xdg/common-lisp/"
                                                directory "/50-fiveam.conf"))
                        (target (string-append (getenv "CL_UNION") relative)))
                   (delete-file target)
                   (symlink (string-append #$sbcl-fiveam-1.4.3 relative)
                            target)))
               '("source-registry.conf.d" "asdf-output-translations.conf.d"))))
          (replace 'check
            (lambda* (#:key tests? #:allow-other-keys)
              (when tests?
                (substitute* "tests/geos/load-tests.lisp"
                  (("\"/usr\"") (string-append "\"" (getcwd) "\"")))
                (substitute* "tests/rest-tests.lisp"
                  (("#!/bin/sh") (string-append "#!" (which "sh"))))
                (setenv "HOME" (getcwd))
                (setenv "TMPDIR" (getcwd))
                (for-each
                 (lambda (system)
                   (invoke "sbcl" "--non-interactive"
                           "--eval" "(require :asdf)"
                           "--eval" "(asdf:load-asd (truename \"graph-db.asd\"))"
                           "--eval" (format #f "(asdf:test-system ~s)" system)))
                 '("graph-db/test" "graph-db/query-test" "graph-db/rules-test"
                   "graph-db/spacetime-test" "graph-db/algorithms-test"
                   "graph-db/geos-test" "graph-db/gui-test"
                   "graph-db/concurrency-test" "graph-db/acid-test"
                   "graph-db/stress-test" "graph-db/concurrent-stress-test"))))))))
    (native-inputs (list sbcl-drakma sbcl-fiveam-1.4.3))
    (inputs
     (list geos
           graphviz
           openssl
           sbcl-alexandria
           sbcl-bordeaux-threads
           sbcl-cffi
           sbcl-cl-json
           sbcl-cl-pdf
           sbcl-cl-ppcre
           sbcl-cl-store
           sbcl-cl-temporal-extent
           sbcl-cl-typesetting
           sbcl-cl-yacc
           sbcl-clack
           sbcl-closer-mop
           sbcl-flexi-streams
           sbcl-hunchentoot
           sbcl-ieee-floats
           sbcl-iterate
           sbcl-lack
           sbcl-local-time
           sbcl-log4cl
           sbcl-md5
           sbcl-ningle
           sbcl-parse-float
           sbcl-parse-number
           sbcl-split-sequence
           sbcl-trivial-timeout
           sbcl-usocket
           sbcl-uuid))
    (home-page "https://github.com/kraison/vivace-graph-v3")
    (synopsis "Graph database for Common Lisp")
    (description "VivaceGraph is an ACID graph database written in Common
Lisp, inspired by CouchDB, neo4j and AllegroGraph.  It provides memory-mapped
storage, user-defined indexes, map-reduce views, MVCC transactions with a
write-ahead log and backup, a Prolog-like query language, claims with temporal
extents and rules over them, graph algorithms with GML, Pajek and Graphviz
input and output, exact geometry through GEOS, master/slave and peer
replication, a REST API and a GUI backend.")
    (license license:expat)))

(define-public cl-vivace-graph
  (sbcl-package->cl-source-package sbcl-vivace-graph))
