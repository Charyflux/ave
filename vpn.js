const os = require("node:os");

// Return a coarse observation only. Never return addresses or other interface names.
function observe(read = os.networkInterfaces) {
  try {
    const rows = read().AveVPN;
    return rows?.some((row) => row.internal === false) ? "present" : "absent";
  } catch {
    return "unknown";
  }
}
module.exports = { observe };
