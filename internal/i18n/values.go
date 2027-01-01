package i18n

import (
	"reflect"
	"sync"
)

// Values says what is marked with the tag say in a language, inside of anything that will be written as JSON:
// always with "yes", else only where the field of that name is true, as somebody wrote the others themselves.
// It returns a copy: catalogs are shared.
func Values(lang string, v any) any {
	if v == nil || all[lang] == nil || len(all[lang].said) == 0 || !speaks(reflect.TypeOf(v)) {
		return v
	}
	return say(lang, reflect.ValueOf(v)).Interface()
}

var speaking sync.Map

// speaks reports whether a type has something marked in it. While it is being found out, a type that contains
// itself counts as one that has not.
func speaks(t reflect.Type) bool {
	if known, ok := speaking.Load(t); ok {
		return known.(bool)
	}
	yes := look(t, map[reflect.Type]bool{})
	speaking.Store(t, yes)
	return yes
}

func look(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		return look(t.Elem(), seen)
	case reflect.Struct:
		for f := range t.Fields() {
			if f.IsExported() && (f.Tag.Get("say") != "" || look(f.Type, seen)) {
				return true
			}
		}
	}
	return false
}

func say(lang string, v reflect.Value) reflect.Value {
	t := v.Type()
	if !speaks(t) {
		return v
	}
	switch t.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(t.Elem())
		out.Elem().Set(say(lang, v.Elem()))
		return out.Convert(t)
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			out.Index(i).Set(say(lang, v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(t, v.Len())
		for k, x := range v.Seq2() {
			out.SetMapIndex(k, say(lang, x))
		}
		return out
	case reflect.Struct:
		out := reflect.New(t).Elem()
		out.Set(v)
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			x := out.Field(i)
			switch when := f.Tag.Get("say"); when {
			case "":
				x.Set(say(lang, x))
				continue
			case "yes":
			default:
				if !v.FieldByName(when).Bool() {
					continue
				}
			}
			switch f.Type.Kind() {
			case reflect.String:
				x.SetString(Say(lang, x.String()))
			case reflect.Slice:
				l := reflect.MakeSlice(f.Type, x.Len(), x.Len())
				for j := range x.Len() {
					l.Index(j).SetString(Say(lang, x.Index(j).String()))
				}
				if !x.IsNil() {
					x.Set(l)
				}
			}
		}
		return out
	}
	return v
}
