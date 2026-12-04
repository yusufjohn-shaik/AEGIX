const { exec } = require("child_process");

function archive(req) {
  const filename = req.query.file;
  exec("tar -czf backup.tar.gz " + filename);
}
