local psql = require("lunet.psql")

assert(type(psql) == "table", "lunet.psql not found")

return psql