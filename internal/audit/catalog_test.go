package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The catalog says exactly what the code records: no type is missing and none is made up.
func TestCatalog(t *testing.T) {
	recorded := map[string]string{} // pattern: where
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			// The texts that a variable of this function may hold.
			held := map[string][]string{}
			ast.Inspect(decl, func(n ast.Node) bool {
				if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
					for i, l := range a.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							held[id.Name] = append(held[id.Name], patterns(a.Rhs[i], nil)...)
						}
					}
				}
				return true
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || !isEvent(lit.Type, file.Name.Name) {
					return true
				}
				for _, e := range lit.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok && kv.Key.(*ast.Ident).Name == "Type" {
						for _, p := range patterns(kv.Value, held) {
							recorded[p] = set.Position(lit.Pos()).String()
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) < 60 {
		t.Fatalf("only %d places found", len(recorded))
	}
	kinds, used := Catalog(), map[string]bool{}
	for p, where := range recorded {
		found := false
		for _, k := range kinds {
			if regexp.MustCompile("^" + p + "$").MatchString(k.Type) {
				found, used[k.Type] = true, true
			}
		}
		if !found || p == ".+" {
			t.Errorf("%s records %s, which is not in the catalog", where, p)
		}
	}
	for _, k := range kinds {
		if !used[k.Type] {
			t.Errorf("nothing records %s", k.Type)
		}
		if k.Name == "" || k.Example["type"] != k.Type {
			t.Errorf("%+v", k)
		}
		for _, o := range kinds {
			if o.Type != k.Type && strings.HasPrefix(o.Type, k.Type) {
				t.Errorf("a webhook for %s would also get %s", k.Type, o.Type)
			}
		}
	}
}

func isEvent(e ast.Expr, pkg string) bool {
	if s, ok := e.(*ast.SelectorExpr); ok {
		x, _ := s.X.(*ast.Ident)
		return x != nil && x.Name == "audit" && s.Sel.Name == "Event"
	}
	id, ok := e.(*ast.Ident)
	return ok && pkg == "audit" && id.Name == "Event"
}

// patterns are regular expressions for the values of an expression; ".+" for what is not known here.
func patterns(e ast.Expr, held map[string][]string) []string {
	switch e := e.(type) {
	case *ast.BasicLit:
		if s, err := strconv.Unquote(e.Value); err == nil {
			return []string{regexp.QuoteMeta(s)}
		}
	case *ast.Ident:
		if len(held[e.Name]) > 0 {
			return held[e.Name]
		}
	case *ast.BinaryExpr:
		var out []string
		for _, a := range patterns(e.X, held) {
			for _, b := range patterns(e.Y, held) {
				out = append(out, a+b)
			}
		}
		return out
	}
	return []string{".+"}
}
