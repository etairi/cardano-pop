--[[
pandoc Lua filter for CIP documents (used by render_html.sh).

pandoc reads a CIP's YAML front matter as metadata, which the default HTML template does not
display. This filter puts the CIP header fields back at the top of the page as a table and,
unless `title` is set, titles the page "CIP-NNNN: <Title>".
]]

local stringify = pandoc.utils.stringify
local FIELDS = { "CIP", "Title", "Category", "Status", "Authors", "Implementors",
                 "Discussions", "Created", "License" }

local function escape(s)
  return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"))
end

local function render(value)
  local kind = pandoc.utils.type(value)
  if kind == "Inlines" then
    return pandoc.write(pandoc.Pandoc({ pandoc.Plain(value) }), "html"):gsub("\n$", "")
  elseif kind == "Blocks" then
    return pandoc.write(pandoc.Pandoc(value), "html")
  elseif kind == "List" then
    local parts = {}
    for _, item in ipairs(value) do
      parts[#parts + 1] = render(item)
    end
    return table.concat(parts, "<br>")
  elseif kind == "table" then -- a YAML mapping, e.g. "Original PR: <url>"
    local parts = {}
    for key, item in pairs(value) do
      parts[#parts + 1] = escape(key) .. ": " .. render(item)
    end
    table.sort(parts)
    return table.concat(parts, "<br>")
  end
  return escape(stringify(value))
end

function Pandoc(doc)
  local meta = doc.meta
  local rows = {}
  for _, field in ipairs(FIELDS) do
    if meta[field] ~= nil then
      rows[#rows + 1] = '<tr><th scope="row">' .. field .. "</th><td>" .. render(meta[field]) .. "</td></tr>"
    end
  end
  if #rows > 0 then
    doc.blocks:insert(1, pandoc.RawBlock("html",
      '<table class="cip-header">\n' .. table.concat(rows, "\n") .. "\n</table>"))
  end
  if meta.title == nil and meta.Title ~= nil then
    local number = tonumber(stringify(meta.CIP or ""))
    local prefix = number and string.format("CIP-%04d: ", number) or ""
    meta.title = prefix .. stringify(meta.Title)
  end
  doc.meta = meta
  return doc
end
