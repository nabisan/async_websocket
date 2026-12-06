# Drop the *log derefs after log_syntax v0.1.1

- STATUS: OPEN
- PRIORITY: 20
- TAGS:

Examples write info!(*log, ...) because log_syntax has no impl for
Rc<L> (log_syntax task 20261206-240001). Remove the derefs after that
release.
