-- landscape.lua -- pandoc filter used by pdf_build.py.
-- Numbers every table in document order (attribute data-t). Tables named in LANDSCAPE ("3,7") are put in a Div of
-- class "landscape", which pdf.css sends to a landscape page; a top-level table takes the heading and short lead-in
-- just before it along, so a heading is never left alone at the foot of a portrait page. Adjacent landscape tables
-- share one Div. Tables named in LANDSCAPE_TIGHT also get class "tight" (pdf.css lets them break inside long words).
local function ids(var)
  local s = {}
  for n in (os.getenv(var) or ""):gmatch("%d+") do s[tonumber(n)] = true end
  return s
end
local wanted, tight = ids("LANDSCAPE"), ids("LANDSCAPE_TIGHT")

local function is_landscape_div(b)
  return b and b.tag == "Div" and b.attr.classes:includes("landscape")
end

function Pandoc(doc)
  local n = 0
  doc = doc:walk({
    traverse = "topdown",
    Table = function(t)
      n = n + 1
      t.attr.attributes["data-t"] = tostring(n)
      if tight[n] then t.attr.classes:insert("tight") end
      return t
    end,
  })
  local placed, out = {}, pandoc.Blocks({})
  for _, b in ipairs(doc.blocks) do
    local id = b.tag == "Table" and tonumber(b.attr.attributes["data-t"]) or nil
    if id and wanted[id] then
      placed[id] = true
      if is_landscape_div(out[#out]) then
        out[#out].content:insert(b)
      else
        local take = pandoc.Blocks({})
        local last = out[#out]
        -- a lead-in paragraph (at most 1500 characters) goes with the table when it follows a heading or ends
        -- with a colon (it introduces the table)
        if last and (last.tag == "Para" or last.tag == "Plain") and #pandoc.utils.stringify(last) <= 1500
            and ((out[#out - 1] and out[#out - 1].tag == "Header") or pandoc.utils.stringify(last):match(":%s*$")) then
          take:insert(1, out:remove())
        end
        if out[#out] and out[#out].tag == "Header" then take:insert(1, out:remove()) end
        take:insert(b)
        out:insert(pandoc.Div(take, pandoc.Attr("", { "landscape" })))
      end
    else
      out:insert(b)
    end
  end
  doc.blocks = out
  -- a wanted table that is not top-level (inside a list or a div) is wrapped on its own
  return doc:walk({
    Table = function(t)
      local id = tonumber(t.attr.attributes["data-t"])
      if id and wanted[id] and not placed[id] then
        placed[id] = true
        return pandoc.Div({ t }, pandoc.Attr("", { "landscape" }))
      end
    end,
  })
end
