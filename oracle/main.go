// Command oracle computes membership using the upstream Kubernetes selector implementation.
// The input stream contains projected labels only. No cluster or kubeconfig is used.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

type Query struct {
	Selector  metav1.LabelSelector
	Resources map[string]map[string]string
}

func main() {
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	encoder := json.NewEncoder(os.Stdout)
	for {
		var query Query
		err := decoder.Decode(&query)
		if err == io.EOF {
			return
		}
		if err != nil {
			fail(err)
		}
		matcher, err := metav1.LabelSelectorAsSelector(&query.Selector)
		if err != nil {
			fail(err)
		}
		members := []string{}
		for id, resource := range query.Resources {
			if matcher.Matches(labels.Set(resource)) {
				members = append(members, id)
			}
		}
		sort.Strings(members)
		if err := encoder.Encode(members); err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
