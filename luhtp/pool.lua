local pool = {}
pool.__index = pool

function pool:new(asize, tsize, meta)
    local obj = {
        asize = asize or 0,
        tsize = tsize or 0,
        count = 0,
        items = {},
        meta  = meta
    }

    return setmetatable(obj, pool)
end

function pool:get()
    local count = self.count
    if count > 0 then
        local item = self.items[count]
        self.items[count] = nil
        self.count = count - 1
        return item
    end

    local obj = table.new(self.asize, self.tsize)
    if self.meta then
        return setmetatable(obj, self.meta)
    end
    return obj
end

function pool:free(item)
    local count = self.count
    table.clear(item)
    count = count + 1
    self.items[count] = item
    self.count = count
end

return pool