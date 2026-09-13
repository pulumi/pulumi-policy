// Copyright 2026, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

var (
	propertyValueType   = reflect.TypeFor[property.Value]()
	propertyMapType     = reflect.TypeFor[property.Map]()
	propertyArrayType   = reflect.TypeFor[property.Array]()
	propertyAssetType   = reflect.TypeFor[property.Asset]()
	propertyArchiveType = reflect.TypeFor[property.Archive]()
	resourceRefType     = reflect.TypeFor[property.ResourceReference]()
)

// DecodeProps decodes resource properties into target, which must be a non-nil pointer.
//
// Struct fields match properties by their `pulumi` tag, then their `json` tag, then their Go name. When no property
// matches exactly, the first property whose name matches case-insensitively is used, as in encoding/json. A tag of
// "-" skips the field. The fields of an untagged embedded struct are promoted, and an outer field wins over a promoted
// field of the same name. Missing and null properties leave the zero value. Secret values decode to their plaintext.
// Numbers decode into integer fields only when they are whole and in range. Fields of type property.Value,
// *property.Value, property.Map, property.Array, property.Asset, property.Archive, and property.ResourceReference
// receive the value as is, and property.Value and *property.Value fields also receive computed values.
//
// DecodeProps returns *UnknownValueError when it reaches a computed value. It reads only the properties that target
// declares, so a computed value in any other property is not an error. Error messages never contain property values.
//
// Unlike encoding/json, one property can fill two fields whose names differ only in case, embedded struct pointers
// are not promoted, and a null property decodes into a non-nil *property.Value that holds the null value.
func DecodeProps(props property.Map, target any) error {
	rv := reflect.ValueOf(target)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("policy: DecodeProps target must be a non-nil pointer, got %T", target)
	}
	return decodeValue(property.New(props), rv.Elem(), nil)
}

// propertyPath is a linked list of path segments, rendered only when an error needs it.
type propertyPath struct {
	parent  *propertyPath
	key     string
	index   int
	isIndex bool
}

func (p *propertyPath) String() string {
	if p == nil {
		return "."
	}
	var segments []*propertyPath
	for s := p; s != nil; s = s.parent {
		segments = append(segments, s)
	}
	var b strings.Builder
	for i := len(segments) - 1; i >= 0; i-- {
		if s := segments[i]; s.isIndex {
			b.WriteString("[" + strconv.Itoa(s.index) + "]")
		} else {
			b.WriteString("." + s.key)
		}
	}
	return b.String()
}

func decodeValue(v property.Value, dst reflect.Value, path *propertyPath) error {
	switch {
	case dst.Type() == propertyValueType:
		dst.Set(reflect.ValueOf(v))
		return nil
	case dst.Kind() == reflect.Pointer && dst.Type().Elem() == propertyValueType:
		elem := reflect.New(propertyValueType)
		elem.Elem().Set(reflect.ValueOf(v))
		dst.Set(elem)
		return nil
	case v.IsComputed():
		return &UnknownValueError{Path: path.String()}
	case v.IsNull():
		dst.SetZero()
		return nil
	}

	switch dst.Type() {
	case propertyMapType:
		if !v.IsMap() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(v.AsMap()))
		return nil
	case propertyArrayType:
		if !v.IsArray() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(v.AsArray()))
		return nil
	case propertyAssetType:
		if !v.IsAsset() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(v.AsAsset()))
		return nil
	case propertyArchiveType:
		if !v.IsArchive() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(v.AsArchive()))
		return nil
	case resourceRefType:
		if !v.IsResourceReference() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(v.AsResourceReference()))
		return nil
	}

	switch dst.Kind() {
	case reflect.Pointer:
		elem := reflect.New(dst.Type().Elem())
		if err := decodeValue(v, elem.Elem(), path); err != nil {
			return err
		}
		dst.Set(elem)
	case reflect.Interface:
		if dst.NumMethod() != 0 {
			return unsupportedType(dst.Type(), path)
		}
		plain, err := plainValue(v, path)
		if err != nil {
			return err
		}
		dst.Set(reflect.ValueOf(&plain).Elem())
	case reflect.Bool:
		if !v.IsBool() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.SetBool(v.AsBool())
	case reflect.String:
		if !v.IsString() {
			return typeMismatch(v, dst.Type(), path)
		}
		dst.SetString(v.AsString())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if !v.IsNumber() {
			return typeMismatch(v, dst.Type(), path)
		}
		n := v.AsNumber()
		// 2^63 is exactly representable as a float64, so the bounds below are exact.
		if n != math.Trunc(n) || n < -(1<<63) || n >= 1<<63 || dst.OverflowInt(int64(n)) {
			return numberOutOfRange(dst.Type(), path)
		}
		dst.SetInt(int64(n))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if !v.IsNumber() {
			return typeMismatch(v, dst.Type(), path)
		}
		n := v.AsNumber()
		if n != math.Trunc(n) || n < 0 || n >= 1<<64 || dst.OverflowUint(uint64(n)) {
			return numberOutOfRange(dst.Type(), path)
		}
		dst.SetUint(uint64(n))
	case reflect.Float32, reflect.Float64:
		if !v.IsNumber() {
			return typeMismatch(v, dst.Type(), path)
		}
		n := v.AsNumber()
		if dst.OverflowFloat(n) {
			return numberOutOfRange(dst.Type(), path)
		}
		dst.SetFloat(n)
	case reflect.Slice:
		if !v.IsArray() {
			return typeMismatch(v, dst.Type(), path)
		}
		arr := v.AsArray()
		slice := reflect.MakeSlice(dst.Type(), arr.Len(), arr.Len())
		for i, elem := range arr.All {
			if err := decodeValue(elem, slice.Index(i), &propertyPath{parent: path, index: i, isIndex: true}); err != nil {
				return err
			}
		}
		dst.Set(slice)
	case reflect.Map:
		if dst.Type().Key().Kind() != reflect.String {
			return unsupportedType(dst.Type(), path)
		}
		if !v.IsMap() {
			return typeMismatch(v, dst.Type(), path)
		}
		m := v.AsMap()
		out := reflect.MakeMapWithSize(dst.Type(), m.Len())
		// Visit keys in a stable order so the reported error is deterministic.
		for key, elem := range m.AllStable {
			ev := reflect.New(dst.Type().Elem()).Elem()
			if err := decodeValue(elem, ev, &propertyPath{parent: path, key: key}); err != nil {
				return err
			}
			out.SetMapIndex(reflect.ValueOf(key).Convert(dst.Type().Key()), ev)
		}
		dst.Set(out)
	case reflect.Struct:
		if !v.IsMap() {
			return typeMismatch(v, dst.Type(), path)
		}
		m := v.AsMap()
		for _, field := range structFields(dst.Type()) {
			key, elem, ok := lookupProperty(m, field.name)
			if !ok {
				continue
			}
			if err := decodeValue(elem, dst.FieldByIndex(field.index), &propertyPath{parent: path, key: key}); err != nil {
				return err
			}
		}
	default:
		return unsupportedType(dst.Type(), path)
	}
	return nil
}

// lookupProperty finds the property for a field name: an exact match first, then the first case-insensitive match
// in key order. The fallback scans the map, O(k) for k properties, and runs only for fields without an exact match.
func lookupProperty(m property.Map, name string) (string, property.Value, bool) {
	if v, ok := m.GetOk(name); ok {
		return name, v, true
	}
	for key, v := range m.AllStable {
		if strings.EqualFold(key, name) {
			return key, v, true
		}
	}
	return "", property.Value{}, false
}

// plainValue converts a property value into plain Go values: nil, bool, float64, string, []any, and map[string]any.
// Assets, archives, and resource references keep their property types.
func plainValue(v property.Value, path *propertyPath) (any, error) {
	switch {
	case v.IsComputed():
		return nil, &UnknownValueError{Path: path.String()}
	case v.IsNull():
		return nil, nil
	case v.IsBool():
		return v.AsBool(), nil
	case v.IsNumber():
		return v.AsNumber(), nil
	case v.IsString():
		return v.AsString(), nil
	case v.IsArray():
		arr := v.AsArray()
		out := make([]any, arr.Len())
		for i, elem := range arr.All {
			plain, err := plainValue(elem, &propertyPath{parent: path, index: i, isIndex: true})
			if err != nil {
				return nil, err
			}
			out[i] = plain
		}
		return out, nil
	case v.IsMap():
		m := v.AsMap()
		out := make(map[string]any, m.Len())
		for key, elem := range m.AllStable {
			plain, err := plainValue(elem, &propertyPath{parent: path, key: key})
			if err != nil {
				return nil, err
			}
			out[key] = plain
		}
		return out, nil
	case v.IsAsset():
		return v.AsAsset(), nil
	case v.IsArchive():
		return v.AsArchive(), nil
	case v.IsResourceReference():
		return v.AsResourceReference(), nil
	}
	return nil, fmt.Errorf("policy: unsupported property value at %s", path)
}

type fieldInfo struct {
	name  string
	index []int
}

// fieldCache maps a struct type to its decodable fields. Entries are immutable once stored.
var fieldCache sync.Map

func structFields(t reflect.Type) []fieldInfo {
	if cached, ok := fieldCache.Load(t); ok {
		return cached.([]fieldInfo)
	}
	actual, _ := fieldCache.LoadOrStore(t, collectFields(t))
	return actual.([]fieldInfo)
}

// collectFields walks t breadth-first so that a field at a shallower embedding depth hides promoted fields with the
// same name. Two fields with the same name at the same depth hide each other, as in encoding/json. Embedded structs
// are only reachable by value, so the walk cannot cycle.
func collectFields(t reflect.Type) []fieldInfo {
	type embedded struct {
		typ   reflect.Type
		index []int
	}

	var fields []fieldInfo
	hidden := map[string]bool{}
	level := []embedded{{typ: t}}
	for len(level) > 0 {
		var next []embedded
		var found []fieldInfo
		counts := map[string]int{}
		for _, e := range level {
			for i := range e.typ.NumField() {
				f := e.typ.Field(i)
				index := append(slices.Clone(e.index), i)
				name, tagged, skip := fieldName(f)
				if skip {
					continue
				}
				if f.Anonymous && !tagged && f.Type.Kind() == reflect.Struct {
					next = append(next, embedded{typ: f.Type, index: index})
					continue
				}
				if !f.IsExported() {
					continue
				}
				found = append(found, fieldInfo{name: name, index: index})
				counts[name]++
			}
		}
		for _, f := range found {
			if !hidden[f.name] && counts[f.name] == 1 {
				fields = append(fields, f)
			}
		}
		for name := range counts {
			hidden[name] = true
		}
		level = next
	}
	return fields
}

// fieldName returns the property name for a struct field, whether the name came from a tag, and whether the field is
// skipped with a "-" tag.
func fieldName(f reflect.StructField) (name string, tagged, skip bool) {
	for _, key := range []string{"pulumi", "json"} {
		tag, ok := f.Tag.Lookup(key)
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "-" {
			return "", true, true
		}
		if name != "" {
			return name, true, false
		}
	}
	return f.Name, false, false
}

func typeMismatch(v property.Value, t reflect.Type, path *propertyPath) error {
	return fmt.Errorf("policy: cannot decode %s into %s at %s", valueKind(v), t, path)
}

// numberOutOfRange omits the number, because the property may be secret.
func numberOutOfRange(t reflect.Type, path *propertyPath) error {
	return fmt.Errorf("policy: cannot decode number into %s at %s: not a whole number in range", t, path)
}

func unsupportedType(t reflect.Type, path *propertyPath) error {
	return fmt.Errorf("policy: cannot decode into unsupported type %s at %s", t, path)
}

func valueKind(v property.Value) string {
	switch {
	case v.IsBool():
		return "bool"
	case v.IsNumber():
		return "number"
	case v.IsString():
		return "string"
	case v.IsArray():
		return "array"
	case v.IsMap():
		return "map"
	case v.IsAsset():
		return "asset"
	case v.IsArchive():
		return "archive"
	case v.IsResourceReference():
		return "resource reference"
	case v.IsComputed():
		return "computed value"
	default:
		return "null"
	}
}
