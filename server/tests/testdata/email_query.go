package main

func emailQueryWire(root string) []any {
	return mailWire(root, map[string]string{"inbox": "m1"}, func(record func(...any)) {
		call := func(tag string, args map[string]any) any {
			if _, ok := args["accountId"]; !ok {
				args["accountId"] = account
			}
			return []any{"Email/query", args, tag}
		}
		bySize := []any{map[string]any{"property": "size", "isAscending": false}}
		sorted := []any{map[string]any{"property": "from"}, map[string]any{"property": "sentAt", "isAscending": false}}
		record(call("all", map[string]any{"calculateTotal": true}),
			call("past-fast", map[string]any{"position": 100}),
			call("past-total", map[string]any{"position": 100, "calculateTotal": true}),
			call("empty", map[string]any{"limit": 0, "calculateTotal": true}),
			call("anchor", map[string]any{"anchor": "a-equal", "anchorOffset": -1, "limit": 2, "sort": bySize}),
			call("last", map[string]any{"position": -2, "limit": 1, "sort": bySize}),
			call("collapse", map[string]any{"collapseThreads": true, "sort": bySize, "calculateTotal": true}))
		filter := map[string]any{"operator": "AND", "conditions": []any{
			map[string]any{"inMailbox": "#inbox", "after": "2026-01-02T04:04:05+01:00", "before": "2026-01-02T04:04:05Z"},
			map[string]any{"operator": "OR", "conditions": []any{
				map[string]any{"minSize": 10, "maxSize": 14, "hasAttachment": true},
				map[string]any{"subject": "budget_100%", "from": "sender"},
			}},
		}}
		record(call("local-nested", map[string]any{"filter": filter, "calculateTotal": true}),
			call("like-literal", map[string]any{"filter": map[string]any{"subject": "_100%"}}),
			call("kw", map[string]any{"filter": map[string]any{"someInThreadHaveKeyword": "$seen", "notKeyword": "project"}}),
			call("without-role", map[string]any{"filter": map[string]any{"inMailboxOtherThan": []string{"hidden"}, "noneInThreadHaveKeyword": "project"}}),
			call("empty-list", map[string]any{"filter": map[string]any{"inMailboxOtherThan": []string{}}}),
			call("addr-sort", map[string]any{"filter": map[string]any{"maxSize": 25}, "sort": sorted}),
			call("keyword-sort", map[string]any{"filter": map[string]any{"maxSize": 25}, "sort": []any{map[string]any{"property": "allInThreadHaveKeyword", "keyword": "$seen", "isAscending": false}}}))
		record(call("query", map[string]any{"filter": map[string]any{"hasKeyword": "project"}, "calculateTotal": true}),
			[]any{"Email/get", map[string]any{"accountId": account, "#ids": map[string]string{"resultOf": "query", "name": "Email/query", "path": "/ids"}, "properties": []string{"id", "threadId", "size"}}, "messages"},
			[]any{"Email/queryChanges", map[string]any{"accountId": account, "sinceQueryState": "old"}, "changes"},
			call("bad-limit", map[string]any{"accountId": "unknown", "limit": -1}),
			call("bad-filter", map[string]any{"filter": map[string]any{"unknown": "property"}}),
			call("bad-sort", map[string]any{"sort": []any{map[string]any{"property": "sizeText"}}}),
			call("bad-anchor", map[string]any{"anchor": "missing"}))
	})
}
