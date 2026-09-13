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
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scalarFields struct {
	Bool        bool    `pulumi:"bool"`
	String      string  `pulumi:"string"`
	Int         int     `pulumi:"int"`
	Int8        int8    `pulumi:"int8"`
	Uint8       uint8   `pulumi:"uint8"`
	Int64       int64   `pulumi:"int64"`
	Float32     float32 `pulumi:"float32"`
	Float64     float64 `json:"float64,omitempty"`
	Untagged    string
	Skipped     string `pulumi:"-"`
	JSONSkipped string `json:"-"`
	unexported  string
}

func TestDecodeProps_Scalars_MatchTagsAndNames(t *testing.T) {
	t.Parallel()

	input := props(map[string]property.Value{
		"bool":        property.New(true),
		"string":      property.New("hello, 世界"),
		"int":         property.New(-42.0),
		"int8":        property.New(-128.0),
		"uint8":       property.New(255.0),
		"int64":       property.New(-9223372036854775808.0),
		"float32":     property.New(1.5),
		"float64":     property.New(2.25),
		"Untagged":    property.New("by name"),
		"Skipped":     property.New("ignored"),
		"-":           property.New("ignored"),
		"JSONSkipped": property.New("ignored"),
		"unexported":  property.New("ignored"),
		"extra":       property.New("not declared"),
	})

	var got scalarFields
	require.NoError(t, DecodeProps(input, &got))

	assert.Equal(t, scalarFields{
		Bool:     true,
		String:   "hello, 世界",
		Int:      -42,
		Int8:     -128,
		Uint8:    255,
		Int64:    math.MinInt64,
		Float32:  1.5,
		Float64:  2.25,
		Untagged: "by name",
	}, got)
}

func TestDecodeProps_NumbersOutOfRange_ReturnError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		target  any
		value   float64
		wantErr string
	}{
		{name: "fraction into int", target: new(struct{ V int }), value: 1.5, wantErr: "cannot decode number into int at .V"},
		{name: "above int8", target: new(struct{ V int8 }), value: 128, wantErr: "cannot decode number into int8 at .V"},
		{name: "below int8", target: new(struct{ V int8 }), value: -129, wantErr: "into int8"},
		{name: "2^63 into int64", target: new(struct{ V int64 }), value: 1 << 63, wantErr: "into int64"},
		{name: "NaN into int", target: new(struct{ V int }), value: math.NaN(), wantErr: "cannot decode number into int at .V"},
		{name: "infinity into int", target: new(struct{ V int }), value: math.Inf(1), wantErr: "cannot decode number into int at .V"},
		{name: "negative into uint", target: new(struct{ V uint }), value: -1, wantErr: "into uint at .V"},
		{name: "above uint8", target: new(struct{ V uint8 }), value: 256, wantErr: "into uint8"},
		{name: "2^64 into uint64", target: new(struct{ V uint64 }), value: 1 << 64, wantErr: "into uint64"},
		{name: "above float32", target: new(struct{ V float32 }), value: math.MaxFloat64, wantErr: "into float32"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := DecodeProps(props(map[string]property.Value{"V": property.New(tt.value)}), tt.target)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestDecodeProps_TypeMismatch_ReportsPath(t *testing.T) {
	t.Parallel()

	type rule struct {
		Port int `pulumi:"port"`
	}
	var target struct {
		Rules []rule `pulumi:"rules"`
	}
	input := props(map[string]property.Value{
		"rules": property.New([]property.Value{
			property.New(props(map[string]property.Value{"port": property.New(80.0)})),
			property.New(props(map[string]property.Value{"port": property.New("443")})),
		}),
	})

	err := DecodeProps(input, &target)

	assert.EqualError(t, err, "policy: cannot decode string into int at .rules[1].port")
}

func TestDecodeProps_NestedValues_Decode(t *testing.T) {
	t.Parallel()

	type rule struct {
		Port int `pulumi:"port"`
	}
	type nested struct {
		Name string `pulumi:"name"`
	}
	type target struct {
		Tags         map[string]string `pulumi:"tags"`
		Rules        []rule            `pulumi:"rules"`
		Pointer      *nested           `pulumi:"pointer"`
		Missing      *nested           `pulumi:"missing"`
		Null         *string           `pulumi:"null"`
		Any          any               `pulumi:"any"`
		Raw          property.Value    `pulumi:"raw"`
		RawMap       property.Map      `pulumi:"rawMap"`
		RawArray     property.Array    `pulumi:"rawArray"`
		EmptyList    []string          `pulumi:"emptyList"`
		NamedStrings map[string]*int   `pulumi:"namedStrings"`
	}
	rawMap := props(map[string]property.Value{"k": property.New("v")})
	input := props(map[string]property.Value{
		"tags": property.New(props(map[string]property.Value{"owner": property.New("team")})),
		"rules": property.New([]property.Value{
			property.New(props(map[string]property.Value{"port": property.New(80.0)})),
		}),
		"pointer": property.New(props(map[string]property.Value{"name": property.New("n")})),
		"null":    property.New(property.Null),
		"any": property.New(props(map[string]property.Value{
			"list": property.New([]property.Value{property.New(1.0), property.New(true), property.New(property.Null)}),
		})),
		"raw":          property.New("raw value"),
		"rawMap":       property.New(rawMap),
		"rawArray":     property.New([]property.Value{property.New("x")}),
		"emptyList":    property.New([]property.Value{}),
		"namedStrings": property.New(props(map[string]property.Value{"a": property.New(1.0), "b": property.New(property.Null)})),
	})

	var got target
	require.NoError(t, DecodeProps(input, &got))

	assert.Equal(t, map[string]string{"owner": "team"}, got.Tags)
	assert.Equal(t, []rule{{Port: 80}}, got.Rules)
	assert.Equal(t, &nested{Name: "n"}, got.Pointer)
	assert.Nil(t, got.Missing)
	assert.Nil(t, got.Null)
	assert.Equal(t, map[string]any{"list": []any{1.0, true, nil}}, got.Any)
	assert.Equal(t, "raw value", got.Raw.AsString())
	assert.True(t, mapsEqual(rawMap, got.RawMap))
	assert.Equal(t, 1, got.RawArray.Len())
	assert.Equal(t, []string{}, got.EmptyList)
	assert.Equal(t, map[string]*int{"a": ptr(1), "b": nil}, got.NamedStrings)
}

func TestDecodeProps_NullValue_ResetsPresetField(t *testing.T) {
	t.Parallel()

	target := struct {
		Name *string `pulumi:"name"`
		Size int     `pulumi:"size"`
	}{Name: ptr("preset"), Size: 3}

	err := DecodeProps(props(map[string]property.Value{
		"name": property.New(property.Null),
		"size": property.New(property.Null),
	}), &target)
	require.NoError(t, err)

	assert.Nil(t, target.Name)
	assert.Zero(t, target.Size)
}

func TestDecodeProps_SecretValues_DecodeToPlaintext(t *testing.T) {
	t.Parallel()

	var got struct {
		Password string            `pulumi:"password"`
		Nested   map[string]string `pulumi:"nested"`
		Any      any               `pulumi:"any"`
	}
	input := props(map[string]property.Value{
		"password": property.New("hunter2").WithSecret(true),
		"nested": property.New(props(map[string]property.Value{
			"token": property.New("t").WithSecret(true),
		})).WithSecret(true),
		"any": property.New("s").WithSecret(true),
	})

	require.NoError(t, DecodeProps(input, &got))

	assert.Equal(t, "hunter2", got.Password)
	assert.Equal(t, map[string]string{"token": "t"}, got.Nested)
	assert.Equal(t, "s", got.Any)
}

func TestDecodeProps_ComputedValue_ReturnsUnknownValueError(t *testing.T) {
	t.Parallel()

	computed := property.New(property.Computed)
	tests := []struct {
		name     string
		input    property.Map
		target   any
		wantPath string
	}{
		{
			name:  "top-level field",
			input: props(map[string]property.Value{"prefix": computed}),
			target: new(struct {
				Prefix string `pulumi:"prefix"`
			}),
			wantPath: ".prefix",
		},
		{
			name:  "secret computed field",
			input: props(map[string]property.Value{"prefix": computed.WithSecret(true)}),
			target: new(struct {
				Prefix *string `pulumi:"prefix"`
			}),
			wantPath: ".prefix",
		},
		{
			name: "map entry",
			input: props(map[string]property.Value{
				"tags": property.New(props(map[string]property.Value{"owner": computed})),
			}),
			target: new(struct {
				Tags map[string]string `pulumi:"tags"`
			}),
			wantPath: ".tags.owner",
		},
		{
			name: "array element field",
			input: props(map[string]property.Value{"rules": property.New([]property.Value{
				property.New(props(map[string]property.Value{"port": property.New(1.0)})),
				property.New(props(map[string]property.Value{"port": computed})),
			})}),
			target: new(struct {
				Rules []struct {
					Port int `pulumi:"port"`
				} `pulumi:"rules"`
			}),
			wantPath: ".rules[1].port",
		},
		{
			name: "inside any",
			input: props(map[string]property.Value{
				"extra": property.New(props(map[string]property.Value{"a": property.New([]property.Value{computed})})),
			}),
			target: new(struct {
				Extra any `pulumi:"extra"`
			}),
			wantPath: ".extra.a[0]",
		},
		{
			name:  "into a property.Map field",
			input: props(map[string]property.Value{"tags": computed}),
			target: new(struct {
				Tags property.Map `pulumi:"tags"`
			}),
			wantPath: ".tags",
		},
		{
			name:     "whole map into any",
			input:    props(map[string]property.Value{"a": computed}),
			target:   new(any),
			wantPath: ".a",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := DecodeProps(tt.input, tt.target)

			var unknown *UnknownValueError
			require.ErrorAs(t, err, &unknown)
			assert.Equal(t, tt.wantPath, unknown.Path)
			assert.EqualError(t, err, "value at "+tt.wantPath+" can't be known during preview")
		})
	}
}

func TestDecodeProps_ComputedValueNotDeclared_Succeeds(t *testing.T) {
	t.Parallel()

	var got struct {
		Length int `pulumi:"length"`
	}
	input := props(map[string]property.Value{
		"length": property.New(5.0),
		"result": property.New(property.Computed),
	})

	require.NoError(t, DecodeProps(input, &got))
	assert.Equal(t, 5, got.Length)
}

func TestDecodeProps_ComputedIntoPropertyValue_Succeeds(t *testing.T) {
	t.Parallel()

	var got struct {
		Result property.Value `pulumi:"result"`
	}

	require.NoError(t, DecodeProps(props(map[string]property.Value{"result": property.New(property.Computed)}), &got))
	assert.True(t, got.Result.IsComputed())
}

func TestDecodeProps_InvalidTarget_ReturnsError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		target any
	}{
		{name: "nil", target: nil},
		{name: "struct value", target: struct{}{}},
		{name: "nil pointer", target: (*struct{})(nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := DecodeProps(property.Map{}, tt.target)
			assert.ErrorContains(t, err, "DecodeProps target must be a non-nil pointer")
		})
	}
}

func TestDecodeProps_UnsupportedTargetTypes_ReturnError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		target any
	}{
		{name: "map with int keys", target: new(struct{ V map[int]string })},
		{name: "channel", target: new(struct{ V chan int })},
		{name: "interface with methods", target: new(struct{ V fmt.Stringer })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input := props(map[string]property.Value{
				"V": property.New(props(map[string]property.Value{"1": property.New("x")})),
			})
			err := DecodeProps(input, tt.target)
			assert.ErrorContains(t, err, "cannot decode into unsupported type")
		})
	}
}

func TestDecodeProps_AssetField_ReceivesAsset(t *testing.T) {
	t.Parallel()

	a, err := resource.NewTextAsset("contents")
	require.NoError(t, err)
	var got struct {
		Code property.Asset `pulumi:"code"`
	}

	require.NoError(t, DecodeProps(props(map[string]property.Value{"code": property.New(a)}), &got))
	assert.Equal(t, "contents", got.Code.Text)

	err = DecodeProps(props(map[string]property.Value{"code": property.New("not an asset")}), &got)
	assert.EqualError(t, err, "policy: cannot decode string into *asset.Asset at .code")
}

// FuzzDecodeProps checks that decoding arbitrary JSON-shaped properties never panics.
func FuzzDecodeProps(f *testing.F) {
	f.Add([]byte(`{"length": 5, "tags": {"owner": "team"}, "rules": [{"port": 80}]}`))
	f.Add([]byte(`{"length": 1e300, "rules": {"port": "x"}, "tags": [1, 2]}`))
	f.Add([]byte(`{"length": -1.5, "rules": [null, {"port": 9007199254740993}]}`))

	type target struct {
		Length uint8             `pulumi:"length"`
		Tags   map[string]string `pulumi:"tags"`
		Rules  []struct {
			Port int32 `pulumi:"port"`
		} `pulumi:"rules"`
		Any any `pulumi:"any"`
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var raw map[string]any
		if json.Unmarshal(data, &raw) != nil {
			return
		}
		input := resource.FromResourcePropertyMap(resource.NewPropertyMapFromMap(raw))

		// JSON input has no computed values, so decoding either succeeds or reports a type error.
		var typed target
		if err := DecodeProps(input, &typed); err != nil {
			require.ErrorContains(t, err, "policy: cannot decode")
		}
		var untyped any
		require.NoError(t, DecodeProps(input, &untyped))
	})
}

func TestDecodeProps_SecretNumberOutOfRange_ErrorOmitsValue(t *testing.T) {
	t.Parallel()

	var target struct {
		PIN int `pulumi:"pin"`
	}

	err := DecodeProps(props(map[string]property.Value{"pin": property.New(4821.5).WithSecret(true)}), &target)

	require.Error(t, err)
	assert.NotContains(t, err.Error(), "4821")
}

type CommonFields struct {
	ID   string `pulumi:"id"`
	Name string `pulumi:"name"`
}

type regionFields struct {
	Region string `pulumi:"region"`
}

func TestDecodeProps_EmbeddedStructs_PromoteFields(t *testing.T) {
	t.Parallel()

	var got struct {
		CommonFields
		regionFields
		Name   string       `pulumi:"name"`
		Tagged CommonFields `pulumi:"tagged"`
	}
	input := props(map[string]property.Value{
		"id":     property.New("abc"),
		"name":   property.New("outer"),
		"region": property.New("us-west-2"),
		"tagged": property.New(props(map[string]property.Value{"id": property.New("t")})),
	})

	require.NoError(t, DecodeProps(input, &got))

	assert.Equal(t, "abc", got.ID)
	assert.Empty(t, got.CommonFields.Name, "the outer Name field hides the promoted one")
	assert.Equal(t, "outer", got.Name)
	assert.Equal(t, "us-west-2", got.Region)
	assert.Equal(t, CommonFields{ID: "t"}, got.Tagged)
}

type otherIDFields struct {
	ID string `pulumi:"id"`
}

func TestDecodeProps_ConflictingPromotedFields_NeitherIsSet(t *testing.T) {
	t.Parallel()

	var got struct {
		CommonFields
		otherIDFields
	}

	require.NoError(t, DecodeProps(props(map[string]property.Value{"id": property.New("abc")}), &got))

	assert.Empty(t, got.CommonFields.ID)
	assert.Empty(t, got.otherIDFields.ID)
}

func TestDecodeProps_FieldNames_MatchCaseInsensitivelyAfterExactMatch(t *testing.T) {
	t.Parallel()

	var got struct {
		Length    int
		MinLength int `pulumi:"minlength"`
		Name      string
	}
	input := props(map[string]property.Value{
		"length":    property.New(5.0),
		"minLength": property.New(3.0),
		"Name":      property.New("exact"),
		"name":      property.New("folded"),
	})

	require.NoError(t, DecodeProps(input, &got))

	assert.Equal(t, 5, got.Length)
	assert.Equal(t, 3, got.MinLength)
	assert.Equal(t, "exact", got.Name)
}

func TestDecodeProps_ComputedIntoPropertyValuePointer_Succeeds(t *testing.T) {
	t.Parallel()

	var got struct {
		Result *property.Value `pulumi:"result"`
	}

	require.NoError(t, DecodeProps(props(map[string]property.Value{"result": property.New(property.Computed)}), &got))

	require.NotNil(t, got.Result)
	assert.True(t, got.Result.IsComputed())
}
