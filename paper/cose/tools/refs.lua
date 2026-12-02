function Para(p)
  if pandoc.utils.stringify(p)=="REFSHERE" then return pandoc.Div({}, {id="refs"}) end
end
