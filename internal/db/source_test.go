package db_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bloopdex/wardreeve/internal/testkit"
)

// Row-level security keeps tenants apart even if a query forgets them, but a forgotten tenant is
// still a mistake: the query would be slow, and one layer of two would be missing (TN-02).
func TestEveryQueryNamesTheTenant(t *testing.T) {
	d := testkit.Open(t)
	rows, err := d.Pool.Query(t.Context(), `SELECT DISTINCT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'tenant_id'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		tables = append(tables, s)
	}
	touches := regexp.MustCompile(`(?i)\b(?:FROM|JOIN|INTO|UPDATE)\s+(\w+)`)
	named := regexp.MustCompile(`(?is)tenant_id = |INSERT INTO \S+( AS \w)? \([^)]*tenant_id`)
	across := []string{
		// The callers complete it with the tenant.
		"SELECT id, at, type, actor, target, outcome, data, commitment, NULL::jsonb AS personal FROM audit_events",
		// Which tenant a host name belongs to, inside InPlatform.
		"SELECT t.id, t.slug, t.name, t.status, t.settings, t.limits, t.created_at, t.delete_at FROM tenant_domains d JOIN tenants t ON t.id = d.tenant_id\n\t\t\tWHERE d.host = $1 AND d.verified_at IS NOT NULL",
		// Which tenants have something to deliver, inside InPlatform.
		"SELECT tenant_id AS tenant, kind, CASE WHEN kind IN ('email', 'sms') THEN '' ELSE target END AS target\n\t\t\tFROM outbox WHERE done_at IS NULL AND next_at <= now() GROUP BY 1, 2, 3 ORDER BY min(next_at)",
		// How much waits in all tenants together, for the metrics, inside InPlatform.
		"SELECT count(*), coalesce(extract(epoch FROM now() - min(created_at)), 0)::float8 FROM outbox WHERE done_at IS NULL",
	}
	n := 0
	filepath.WalkDir("..", func(path string, _ fs.DirEntry, _ error) error {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var text func(ast.Expr) string
		text = func(x ast.Expr) string {
			switch x := x.(type) {
			case *ast.BasicLit:
				s, _ := strconv.Unquote(x.Value)
				return s
			case *ast.BinaryExpr:
				return text(x.X) + text(x.Y)
			case *ast.ParenExpr:
				return text(x.X)
			}
			return " ? "
		}
		check := func(x ast.Expr) {
			sql := text(x)
			for _, m := range touches.FindAllStringSubmatch(sql, -1) {
				if !slices.Contains(tables, m[1]) {
					continue
				}
				n++
				if !named.MatchString(sql) && !slices.Contains(across, strings.TrimSpace(sql)) {
					t.Errorf("%s: %s", set.Position(x.Pos()), sql)
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.BinaryExpr:
				if x.Op == token.ADD {
					check(x)
					return false
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					check(x)
				}
			}
			return true
		})
		return nil
	})
	if n < 200 {
		t.Errorf("only %d uses of tables found", n)
	}
}

// An error that says more on its way up is no longer the same value: who compares with == then takes “there is none” for a
// fault of the database, or the other way round.
func TestErrorsAreNotCompared(t *testing.T) {
	name := regexp.MustCompile(`^Err[A-Z]|^err[A-Z]`)
	n := 0
	for _, root := range []string{"..", "../../cmd", "../../client"} {
		filepath.WalkDir(root, func(path string, _ fs.DirEntry, _ error) error {
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			n++
			ast.Inspect(file, func(node ast.Node) bool {
				x, ok := node.(*ast.BinaryExpr)
				if !ok || x.Op != token.EQL && x.Op != token.NEQ {
					return true
				}
				for _, side := range []ast.Expr{x.X, x.Y} {
					id, _ := side.(*ast.Ident)
					if s, ok := side.(*ast.SelectorExpr); ok {
						id = s.Sel
					}
					if id != nil && name.MatchString(id.Name) && id.Name != "ErrAbortHandler" { // what recover returns, which is no error
						t.Errorf("%s: use errors.Is for %s", set.Position(x.Pos()), id.Name)
					}
				}
				return true
			})
			return nil
		})
	}
	if n < 100 {
		t.Errorf("only %d files found", n)
	}
}
