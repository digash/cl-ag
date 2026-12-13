;;;; -*- mode: lisp -*-

(in-package #:cl-ag-contain)

(defconstant +clone-newns+ #x00020000
  "Linux clone/unshare flag creating a private mount namespace.")
(defconstant +clone-newcgroup+ #x02000000
  "Linux clone/unshare flag creating a private cgroup namespace.")
(defconstant +clone-newuts+ #x04000000
  "Linux clone/unshare flag creating a private UTS namespace.")
(defconstant +clone-newipc+ #x08000000
  "Linux clone/unshare flag creating a private IPC namespace.")
(defconstant +clone-newuser+ #x10000000
  "Linux clone/unshare flag creating a private user namespace.")
(defconstant +clone-newpid+ #x20000000
  "Linux clone/unshare flag creating a private PID namespace.")
(defconstant +clone-newnet+ #x40000000
  "Linux clone/unshare flag creating a private network namespace.")
(defconstant +clone-into-cgroup+ #x200000000
  "Linux clone3 flag placing the child directly into a target cgroup fd.")
(defconstant +ms-rdonly+ 1
  "Linux mount(2) flag MS_RDONLY.")
(defconstant +ms-nosuid+ 2
  "Linux mount(2) flag MS_NOSUID.")
(defconstant +ms-nodev+ 4
  "Linux mount(2) flag MS_NODEV.")
(defconstant +ms-noexec+ 8
  "Linux mount(2) flag MS_NOEXEC.")
(defconstant +ms-remount+ 32
  "Linux mount(2) flag MS_REMOUNT.")
(defconstant +ms-bind+ 4096
  "Linux mount(2) flag MS_BIND.")
(defconstant +ms-rec+ 16384
  "Linux mount(2) flag MS_REC.")
(defconstant +ms-private+ 262144
  "Linux mount(2) propagation flag MS_PRIVATE.")
(defconstant +mnt-detach+ 2
  "Linux umount2(2) flag MNT_DETACH for lazy unmount.")
(defconstant +sigchld+ 17
  "POSIX SIGCHLD exit signal passed to clone3(2).")
(defconstant +sys-clone3+ 435
  "Linux syscall number for clone3(2) on x86-64 and arm64.")
(defconstant +sys-pivot-root+
  #+x86-64 155
  #+arm64 41
  #-(or x86-64 arm64) (error "Unsupported architecture for pivot_root(2).")
  "Linux syscall number for pivot_root(2) on the active architecture.")
(defconstant +guest-id+ 1000
  "UID and GID the worker payload runs as inside the container.")

(defun die (format &rest args)
  "Print a cl-ag-contain failure message to stderr and exit with status 125."
  (format *error-output* "cl-ag-contain: ~?~%" format args)
  (finish-output *error-output*)
  (sb-ext:exit :code 125 :abort t))

(defmacro check-syscall (form what &rest args)
  "Evaluate FORM; if negative, DIE naming WHAT (formatted with ARGS) and errno."
  `(when (minusp ,form)
     (die "~? failed: errno ~d" ,what (list ,@args) (sb-alien:get-errno))))

(defun %mount (source target type flags &optional data)
  "Invoke Linux mount(2) directly and return its raw integer result."
  (sb-alien:alien-funcall
   (sb-alien:extern-alien "mount"
                          (function sb-alien:int
                                    sb-alien:c-string sb-alien:c-string
                                    sb-alien:c-string sb-alien:unsigned-long
                                    sb-alien:c-string))
   source target type flags data))

(defun mount* (source target type flags &optional data)
  "Invoke Linux mount(2) and DIE on failure."
  (check-syscall (%mount source target type flags data) "mount ~a" target))

(defun bind-mount (source target &key read-only)
  "Recursively bind-mount SOURCE at TARGET, creating a directory or empty file
mountpoint, and optionally remounting read-only with MS_NOSUID and MS_NODEV."
  (if (posix:s-isdir (posix:stat-mode (posix:stat source)))
      (ensure-directories-exist (concatenate 'string target "/"))
      (progn
        (ensure-directories-exist target)
        (with-open-file (s target :direction :output :if-exists nil :if-does-not-exist :create)
          (declare (ignorable s)))))
  (mount* source target nil (logior +ms-bind+ +ms-rec+))
  (when read-only
    (mount* nil target nil (logior +ms-bind+ +ms-remount+ +ms-rdonly+ +ms-nosuid+ +ms-nodev+))))

(defun write-text-file (path text)
  "Replace PATH with UTF-8 TEXT."
  (with-open-file (s path :direction :output :if-exists :supersede :if-does-not-exist :create)
    (write-string text s)))

(defun map-user-ids (uid gid &optional (pid "self"))
  "Map +GUEST-ID+ to host UID and GID in PID's user namespace after denying setgroups."
  (let ((proc (format nil "/proc/~a/" pid)))
    (write-text-file (concatenate 'string proc "setgroups") "deny")
    (write-text-file (concatenate 'string proc "uid_map") (format nil "~d ~d 1" +guest-id+ uid))
    (write-text-file (concatenate 'string proc "gid_map") (format nil "~d ~d 1" +guest-id+ gid))))

(defun unshare-namespaces (flags)
  "Call unshare(2) with FLAGS, dying on failure."
  (check-syscall
   (sb-alien:alien-funcall
    (sb-alien:extern-alien "unshare" (function sb-alien:int sb-alien:int))
    flags)
   "unshare"))

(defun resolve-container-program (program path)
  "Return PROGRAM if it contains a slash, else search colon-separated PATH for an executable."
  (if (find #\/ program)
      program
      (or (loop for start = 0 then (1+ end)
                for end = (position #\: path :start start)
                for dir = (subseq path start end)
                for candidate = (concatenate 'string dir "/" program)
                when (and (plusp (length dir))
                          (probe-file candidate)
                          (handler-case (progn (posix:access candidate posix:x-ok) t)
                            (posix:syscall-error () nil)))
                  return candidate
                while end)
          (die "executable not found: ~a" program))))

(defun exec-container-payload (program argv env)
  "Call execve(2) on PROGRAM with string lists ARGV and ENV; dies if execve returns."
  (flet ((c-string-vector (strings)
           "Allocate a NULL-terminated foreign char* array containing STRINGS."
           (let ((vec (sb-alien:make-alien sb-alien:c-string (1+ (length strings)))))
             (loop for s in strings for i from 0 do (setf (sb-alien:deref vec i) s))
             (setf (sb-alien:deref vec (length strings)) nil)
             vec)))
    (sb-alien:alien-funcall
     (sb-alien:extern-alien "execve"
                            (function sb-alien:int
                                      sb-alien:c-string
                                      (* sb-alien:c-string)
                                      (* sb-alien:c-string)))
     program (c-string-vector argv) (c-string-vector env))
    (die "execve ~a: errno ~d" program (sb-alien:get-errno))))

(defun bring-loopback-up ()
  "Bring up the loopback interface in the isolated network namespace via SIOCSIFFLAGS."
  (let ((fd (sb-alien:alien-funcall
             (sb-alien:extern-alien "socket"
                                    (function sb-alien:int sb-alien:int sb-alien:int sb-alien:int))
             2 2 0))
        (ifreq (sb-alien:make-alien (sb-alien:unsigned 8) 40)))
    (check-syscall fd "socket")
    (unwind-protect
         (progn
           (dotimes (i 40) (setf (sb-alien:deref ifreq i) 0))
           (loop for c across "lo" for i from 0 do (setf (sb-alien:deref ifreq i) (char-code c)))
           (flet ((call-ioctl (request)
                    "Invoke ioctl(2) on loopback socket FD with REQUEST and IFREQ."
                    (sb-alien:alien-funcall
                     (sb-alien:extern-alien "ioctl"
                                            (function sb-alien:int
                                                      sb-alien:int
                                                      sb-alien:unsigned-long
                                                      (* (sb-alien:unsigned 8))))
                     fd request ifreq)))
             (check-syscall (call-ioctl #x8913) "SIOCGIFFLAGS lo")
             (setf (sb-alien:deref ifreq 16) (logior (sb-alien:deref ifreq 16) #x1 #x40))
             (check-syscall (call-ioctl #x8914) "SIOCSIFFLAGS lo")))
      (sb-alien:free-alien ifreq)
      (posix:close fd))))

(defun build-container-root (spec root)
  "Build the container rootfs at ROOT with /proc, minimal /dev, private /tmp,
/etc identity files, read-only :closure items, writable :shares, and read-only
:exposes (mounted after :shares so credential masks overlay cleanly), then
pivot_root into ROOT and remount / read-only."
  (flet ((at (path)
           "Prefix container PATH with staging mountpoint ROOT."
           (concatenate 'string root path)))
    (mount* nil "/" nil (logior +ms-rec+ +ms-private+))
    (mount* "none" root "tmpfs" 0 "mode=755")
    (ensure-directories-exist (at "/proc/"))
    (mount* "proc" (at "/proc") "proc" (logior +ms-nosuid+ +ms-nodev+ +ms-noexec+))
    (ensure-directories-exist (at "/dev/"))
    (mount* "none" (at "/dev") "tmpfs" (logior +ms-nosuid+ +ms-noexec+) "mode=755")
    (dolist (device '("/dev/null" "/dev/zero" "/dev/full" "/dev/random" "/dev/urandom" "/dev/tty"))
      (when (probe-file device)
        (bind-mount device (at device))))
    (loop for (link . target) in '(("/dev/fd" . "/proc/self/fd")
                                   ("/dev/stdin" . "/proc/self/fd/0")
                                   ("/dev/stdout" . "/proc/self/fd/1")
                                   ("/dev/stderr" . "/proc/self/fd/2"))
          do (posix:symlink target (at link)))
    (ensure-directories-exist (at "/tmp/"))
    (mount* "none" (at "/tmp") "tmpfs" (logior +ms-nosuid+ +ms-nodev+) "mode=1777")
    (ensure-directories-exist (at "/home/sandbox/"))
    (ensure-directories-exist (at "/etc/"))
    (write-text-file (at "/etc/passwd")
                     (format nil "sandbox:x:~d:~d::/home/sandbox:/bin/sh~%" +guest-id+ +guest-id+))
    (write-text-file (at "/etc/group")
                     (format nil "users:x:~d:~%overflow:x:65534:~%" +guest-id+))
    (write-text-file (at "/etc/hosts") (format nil "127.0.0.1 localhost~%"))
    (dolist (item (getf spec :closure))
      (bind-mount item (at item) :read-only t))
    (when (getf spec :shell)
      (ensure-directories-exist (at "/bin/"))
      (posix:symlink (getf spec :shell) (at "/bin/sh")))
    (loop for (source . target) in (getf spec :shares)
          do (bind-mount source (at target)))
    (loop for (source . target) in (getf spec :exposes)
          do (bind-mount source (at target) :read-only t))
    (let ((old (at "/real-root")))
      (posix:mkdir old #o700)
      (check-syscall
       (sb-alien:alien-funcall
        (sb-alien:extern-alien "syscall"
                               (function sb-alien:long sb-alien:long
                                         sb-alien:c-string sb-alien:c-string))
        +sys-pivot-root+ root old)
       "pivot_root"))
    (posix:chdir "/")
    (check-syscall
     (sb-alien:alien-funcall
      (sb-alien:extern-alien "umount2" (function sb-alien:int sb-alien:c-string sb-alien:int))
      "/real-root" +mnt-detach+)
     "umount real-root")
    (posix:rmdir "/real-root")
    (mount* nil "/" nil (logior +ms-bind+ +ms-remount+ +ms-rdonly+))))

(defun clone-container (cgroup-fd)
  "Call clone3(2) into private user, mount, PID, net, IPC, UTS, and cgroup
namespaces (plus CLONE_INTO_CGROUP when CGROUP-FD is non-nil). Requires a
single-threaded caller."
  (let ((args (sb-alien:make-alien (sb-alien:unsigned 64) 11))
        (flags (logior +clone-newuser+ +clone-newns+ +clone-newpid+
                       +clone-newnet+ +clone-newipc+ +clone-newuts+ +clone-newcgroup+
                       (if cgroup-fd +clone-into-cgroup+ 0))))
    (unwind-protect
         (progn
           (dotimes (i 11) (setf (sb-alien:deref args i) 0))
           (setf (sb-alien:deref args 0) flags
                 (sb-alien:deref args 4) +sigchld+
                 (sb-alien:deref args 10) (or cgroup-fd 0))
           (sb-alien:alien-funcall
            (sb-alien:extern-alien "syscall"
                                   (function sb-alien:long sb-alien:long
                                             (* (sb-alien:unsigned 64)) sb-alien:unsigned-long))
            +sys-clone3+ args (* 8 11)))
      (sb-alien:free-alien args))))

(defun become-single-threaded ()
  "Stop SBCL's finalizer thread and wait until only one kernel task remains,
as required by Linux user-namespace creation."
  (sb-impl::finalizer-thread-stop)
  (loop repeat 2000
        while (cdr (directory "/proc/self/task/*/"))
        do (sleep 0.0001)
        finally (when (cdr (directory "/proc/self/task/*/"))
                  (die "cannot become single-threaded"))))

(defun exit-with-child (pid &optional root)
  "Forward SIGTERM/SIGINT/SIGHUP as SIGKILL to container PID 1, reap PID,
remove staging mountpoint ROOT, and exit with the child's status."
  (dolist (signal (list posix:sigterm posix:sigint posix:sighup))
    (sb-sys:enable-interrupt
     signal
     (lambda (&rest args)
       (declare (ignore args))
       (ignore-errors (posix:kill pid posix:sigkill)))))
  (multiple-value-bind (reaped status)
      (loop
        (handler-case (return (posix:waitpid pid 0))
          (posix:syscall-error (e)
            (unless (= (posix:syscall-errno e) posix:eintr)
              (error e)))))
    (declare (ignore reaped))
    (when root
      (ignore-errors (posix:rmdir root)))
    (sb-ext:exit :abort t
                 :code (if (posix:wifexited status)
                           (posix:wexitstatus status)
                           (+ 128 (posix:wtermsig status))))))

(defun run-spec-file (spec-file)
  "Launch the container described by plist SPEC-FILE: clone into 7 private
namespaces, map UID/GID from the parent, assemble and pivot into the read-only
rootfs, lock mounts in a nested user+mount namespace, and exec :argv."
  (let* ((spec (with-open-file (s spec-file)
                 (with-standard-io-syntax
                   (let ((*read-eval* nil))
                     (read s)))))
         (uid (posix:getuid))
         (gid (posix:getgid))
         (root (posix:mkdtemp (concatenate 'string (directory-namestring spec-file) "root-XXXXXX")))
         (cgroup-path (getf spec :cgroup))
         (cgroup-fd (when cgroup-path
                      (handler-case
                          (posix:open cgroup-path (logior posix:o-rdonly posix:o-directory))
                        (error () (die "cannot open cgroup ~a" cgroup-path))))))
    (become-single-threaded)
    (multiple-value-bind (ready-read ready-write) (posix:pipe)
      (let ((pid (clone-container cgroup-fd)))
        (cond
          ((minusp pid)
           (die "clone3 into container namespaces failed: errno ~d" (sb-alien:get-errno)))
          ((plusp pid)
           (posix:close ready-read)
           (when cgroup-fd (posix:close cgroup-fd))
           (map-user-ids uid gid pid)
           (posix:close ready-write)
           (exit-with-child pid root))
          (t
           (posix:close ready-write)
           (when cgroup-fd (posix:close cgroup-fd))
           (let ((byte (sb-alien:make-alien (sb-alien:unsigned 8) 1)))
             (unwind-protect
                  (sb-alien:alien-funcall
                   (sb-alien:extern-alien "read"
                                          (function sb-alien:long sb-alien:int
                                                    (* (sb-alien:unsigned 8)) sb-alien:unsigned-long))
                   ready-read byte 1)
               (sb-alien:free-alien byte)))
           (posix:close ready-read)
           (bring-loopback-up)
           (build-container-root spec root)
           (unshare-namespaces (logior +clone-newuser+ +clone-newns+))
           (map-user-ids +guest-id+ +guest-id+)
           (handler-case (posix:chdir (or (getf spec :cwd) "/"))
             (error () (die "cannot enter working directory ~a" (getf spec :cwd))))
           (let* ((argv (getf spec :argv))
                  (program (resolve-container-program (first argv) (or (getf spec :path) ""))))
             (exec-container-payload program argv (getf spec :env)))))))))

(defun warm-up ()
  "Warm SB-POSIX metadata before saving the executable image to avoid first-stat startup latency."
  (posix:stat "/")
  (probe-file "/"))

(defun main ()
  "Entrypoint for `cl-ag --contain SPEC-FILE`; prints errors to stderr and exits 125."
  (handler-case
      (let* ((args (rest sb-ext:*posix-argv*))
             (tail (member "--contain" args :test #'string=))
             (spec-file (or (second tail) (car (last args)))))
        (unless (and spec-file (plusp (length spec-file)) (not (string= spec-file "--contain")))
          (die "usage: cl-ag --contain SPEC-FILE"))
        (run-spec-file spec-file))
    (error (condition)
      (die "~a" condition))))
