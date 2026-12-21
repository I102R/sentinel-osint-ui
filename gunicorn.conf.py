# FIVE T server settings. Gunicorn reads this file automatically at startup,
# so the Render start command does not need to change.
#
# One worker is required: searches are held in that worker's memory and results
# stream live from it. Threads let several people search at the same time.
workers = 1
worker_class = "gthread"
threads = 8
timeout = 180
keepalive = 5
