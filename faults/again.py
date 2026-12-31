M = [
('x-if-not-an-if', 'internal/depdiff/scripts.go', 'command -v [\\w./@+-]+ >', 'command -v .* >', './internal/depdiff', 'TestJS|TestJSNames|TestJSCommands|TestJSLinks|TestJSLocks|TestJSLimits|TestStores|TestStoreScripts|TestPnpmScripts|TestPnpmScriptEdits|TestRealTrees|TestPinsOfAFile|TestNativeCommands|TestWords'),
('target-other', 'internal/depdiff/js.go', 'if !d.isJS(i) {\n\t\t\tbreak', 'if i.eco != "npm" {\n\t\t\tbreak', './internal/depdiff', 'TestJS|TestJSNames|TestJSCommands|TestJSLinks|TestJSLocks|TestJSLimits|TestStores|TestStoreScripts|TestPnpmScripts|TestPnpmScriptEdits|TestRealTrees|TestPinsOfAFile|TestNativeCommands|TestWords'),
('x-words-with-commands', 'internal/depdiff/scripts.go', '\\$(?:\\w+|@))+"', '\\$(?:\\w+|@|\\(\\w\\)))+"', './internal/depdiff', 'TestJS|TestJSNames|TestJSCommands|TestJSLinks|TestJSLocks|TestJSLimits|TestStores|TestStoreScripts|TestPnpmScripts|TestPnpmScriptEdits|TestRealTrees|TestPinsOfAFile|TestNativeCommands|TestWords'),
]
