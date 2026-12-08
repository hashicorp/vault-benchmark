// Copyright IBM Corp. 2022, 2026
// SPDX-License-Identifier: MPL-2.0

package benchmarktests

import (
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-uuid"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/vault/api"
	vegeta "github.com/tsenart/vegeta/v12/lib"
)

const (
	IdentityTestType = "identity"

	identityPassword           = "id-pw"
	identityMetadataPayloadKey = "benchmark_payload"

	identityWorkloadPopulate  = "populate"
	identityWorkloadLogin     = "login"
	identityWorkloadGroupRead = "group_read"

	identityNoWorkloadPath = "/v1/sys/health"
)

func init() {
	TestList[IdentityTestType] = func() BenchmarkBuilder { return &Identity{} }
}

type Identity struct {
	pathPrefix string
	header     http.Header

	method      string
	runID       string // per-run UUID; seeds every object name so each run is isolated
	mountName   string
	loginPrefix string // mountName + "-entity-" + runID + "-"; precomputed for Target hot path
	metadata    map[string]string

	loginBody  []byte
	loginUsers int
	groupIDs   []string // live ids for group_read; removing that workload simplifies this + Cleanup
	accessors  []string
	aliasCap   int // aliases per filled entity; needed by Cleanup to disable all mounts

	config *IdentityConfig
	logger hclog.Logger
}

type IdentityConfig struct {
	Workload               string `hcl:"workload,optional"`
	EntityCount            int    `hcl:"entity_count,optional"`
	MetadataBytesPerEntity int    `hcl:"metadata_bytes_per_entity,optional"`

	AliasCount int            `hcl:"alias_count,optional"`
	Aliases    *AliasesConfig `hcl:"aliases,block"`

	GroupCount int          `hcl:"group_count,optional"`
	Groups     *GroupConfig `hcl:"groups,block"`

	LoginUsers int `hcl:"login_users,optional"`

	PolicyCount int             `hcl:"policy_count,optional"`
	Policies    *PoliciesConfig `hcl:"policies,block"`

	// TODO: support nested groups (member_group_ids).
}

// AliasesConfig controls alias distribution across entities for the alias_count budget:
// omit or preset="balanced" spreads aliases evenly; "empty" fills nothing;
// "full" gives every entity alias_count aliases; count+size fills only count entities.
type AliasesConfig struct {
	Preset string `hcl:"preset,optional"` // balanced (default) | empty | full
	Count  int    `hcl:"count,optional"`  // partial: entities that get aliases
	Size   int    `hcl:"size,optional"`   // partial: aliases per filled entity
}

// GroupConfig controls member assignment for the group_count groups:
// omit or preset="balanced" spreads entities evenly; "empty" fills nothing;
// "full" puts all entities in every group; count+size fills only count groups.
type GroupConfig struct {
	Preset string `hcl:"preset,optional"` // balanced (default) | empty | full
	Count  int    `hcl:"count,optional"`  // partial: groups that get members
	Size   int    `hcl:"size,optional"`   // partial: members per filled group
}

// PoliciesConfig controls policy distribution across entities for the policy_count budget:
// omit or preset="balanced" spreads policies evenly; "empty" fills nothing;
// "full" attaches all policies to every entity; count+size fills only count entities.
type PoliciesConfig struct {
	Preset string `hcl:"preset,optional"` // balanced (default) | empty | full
	Count  int    `hcl:"count,optional"`  // partial: entities that get policies
	Size   int    `hcl:"size,optional"`   // partial: policies per filled entity
}

func (i *Identity) ParseConfig(body hcl.Body) error {
	testConfig := &struct {
		Config *IdentityConfig `hcl:"config,block"`
	}{
		Config: &IdentityConfig{
			Workload:    identityWorkloadPopulate,
			EntityCount: 1000,
			AliasCount:  0,
			LoginUsers:  100,
			GroupCount:  0,
		},
	}

	diags := gohcl.DecodeBody(body, nil, testConfig)
	if diags.HasErrors() {
		return fmt.Errorf("error decoding to struct: %v", diags)
	}

	c := testConfig.Config
	i.config = c

	if c.EntityCount <= 0 {
		return fmt.Errorf("entity_count must be greater than 0")
	}
	if c.MetadataBytesPerEntity < 0 {
		return fmt.Errorf("metadata_bytes_per_entity must be >= 0")
	}
	if c.AliasCount < 0 {
		return fmt.Errorf("alias_count must be >= 0")
	}
	if c.GroupCount < 0 {
		return fmt.Errorf("group_count must be >= 0")
	}
	if c.LoginUsers < 0 {
		return fmt.Errorf("login_users must be >= 0")
	}

	// Capped at alias_count (a user needs an alias) and entity_count (validateLogins indexes by entity).
	i.loginUsers = min(c.LoginUsers, c.AliasCount, c.EntityCount)

	// TODO: a fourth workload should use a table/interface instead of adding a fourth switch arm.
	switch c.Workload {
	case identityWorkloadPopulate:
	case identityWorkloadLogin:
		if i.loginUsers <= 0 {
			return fmt.Errorf("workload %q requires login_users > 0 and alias_count > 0 so logins resolve to seeded entities", identityWorkloadLogin)
		}
	case identityWorkloadGroupRead:
		if c.GroupCount <= 0 {
			return fmt.Errorf("workload %q requires group_count > 0", identityWorkloadGroupRead)
		}
	default:
		return fmt.Errorf("invalid workload %q: must be one of %q, %q, or %q",
			c.Workload, identityWorkloadPopulate, identityWorkloadLogin, identityWorkloadGroupRead)
	}

	return nil
}

func (i *Identity) Setup(client *api.Client, mountName string, topLevelConfig *TopLevelTargetConfig) (BenchmarkBuilder, error) {
	// identity is a built-in path; RandomMounts is ignored and the runID already isolates each run.
	i.logger = targetLogger.Named(IdentityTestType)

	runID, err := uuid.GenerateUUID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate run id: %w", err)
	}

	result := &Identity{
		config:      i.config,
		logger:      i.logger,
		mountName:   mountName,
		runID:       runID,
		loginPrefix: mountName + "-entity-" + runID + "-",
		loginUsers:  i.loginUsers,
		metadata:    identityMetadataForBytes(i.config.MetadataBytesPerEntity),
	}
	fmt.Printf("IDENTITY_ENTITY_PREFIX=%s\n", result.loginPrefix)
	fmt.Printf("IDENTITY_METADATA_BYTES_PER_ENTITY=%d\n", i.config.MetadataBytesPerEntity)
	if i.config.GroupCount > 0 {
		fmt.Printf("IDENTITY_GROUP_PREFIX=%s\n", objectNamePrefix(mountName, "group", runID))
	}

	var aliasFill, aliasCap int
	if i.config.AliasCount > 0 {
		aliasFill, aliasCap, err = parseAliases(i.config.Aliases, i.config.AliasCount, i.config.EntityCount)
		if err != nil {
			return nil, err
		}
	}

	// If aliases resolve to no filled entities OR no aliases per entity (e.g.
	// preset="empty", or count+size with size=0), no userpass mounts are enabled
	// and no login users can be created or validated.
	if aliasFill == 0 || aliasCap == 0 {
		result.loginUsers = 0
	}

	// One userpass mount per alias slot so each entity can hold aliasCap aliases.
	// Accessors are the one value that can't be derived later; aliases bind by accessor, not path.
	var accessors []string
	if aliasCap > 0 {
		accessors, err = enableUserpassMounts(client, runID, aliasCap)
		if err != nil {
			return nil, err
		}
	}
	result.accessors = accessors
	result.aliasCap = aliasCap

	var policyNames []string
	var polFill, polSize int
	if i.config.PolicyCount > 0 {
		polFill, polSize, err = parsePolicies(i.config.Policies, i.config.PolicyCount, i.config.EntityCount)
		if err != nil {
			return nil, err
		}
		policyNames, err = result.createPolicies(client)
		if err != nil {
			return nil, err
		}
	}

	entityIDs, err := result.createEntities(client, accessors, aliasFill, aliasCap, policyNames, polFill, polSize)
	if err != nil {
		return nil, err
	}

	if i.config.GroupCount > 0 {
		groupFill, groupCap, err := parseGroups(i.config.Groups, i.config.GroupCount, i.config.EntityCount)
		if err != nil {
			return nil, err
		}
		result.groupIDs, err = result.createGroups(client, entityIDs, groupFill, groupCap, policyNames, polFill, polSize)
		if err != nil {
			return nil, err
		}
	}

	if result.loginUsers > 0 {
		if err := result.validateLogins(client, entityIDs); err != nil {
			return nil, err
		}
	}

	result.method, result.pathPrefix = configureAttack(i.config, runID)
	if i.config.Workload == identityWorkloadLogin {
		result.loginBody = fmt.Appendf(nil, `{"password": "%s"}`, identityPassword)
	}
	result.header = generateHeader(client)

	return result, nil
}

func (i *Identity) Target(client *api.Client) vegeta.Target {
	t := vegeta.Target{
		Method: i.method,
		URL:    client.Address() + i.pathPrefix,
		Header: i.header,
	}
	switch i.config.Workload {
	case identityWorkloadLogin:
		t.URL += "/login/" + i.loginPrefix + strconv.Itoa(rand.Intn(i.loginUsers))
		t.Body = i.loginBody
	case identityWorkloadGroupRead:
		t.URL += i.groupIDs[rand.Intn(len(i.groupIDs))]
	}
	return t
}

func (i *Identity) Cleanup(client *api.Client) error {
	if i.config.Workload == identityWorkloadPopulate {
		// TODO: populate intentionally skips cleanup; seeded objects persist for follow-on inspection.
		i.logger.Info("populate workload; leaving seeded identity objects in place")
		return nil
	}

	var allErrs []error

	if i.config.PolicyCount > 0 {
		if err := deletePhase(i.logger, "policy deletion", client, "sys/policies/acl/", identityConcurrency, i.config.PolicyCount, func(idx int) string {
			return objectName(i.mountName, "policy", i.runID, idx)
		}); err != nil {
			allErrs = append(allErrs, err)
		}
	}

	if err := deletePhase(i.logger, "group deletion", client, "identity/group/id/", identityConcurrency, len(i.groupIDs), func(idx int) string {
		return i.groupIDs[idx]
	}); err != nil {
		allErrs = append(allErrs, err)
	}

	if err := deletePhase(i.logger, "entity deletion", client, "identity/entity/name/", identityConcurrency, i.config.EntityCount, func(idx int) string {
		return objectName(i.mountName, "entity", i.runID, idx)
	}); err != nil {
		allErrs = append(allErrs, err)
	}

	for slot := range i.aliasCap {
		mountPath := userpassSlotMountPath(i.runID, slot)
		if err := client.Sys().DisableAuth(mountPath); err != nil {
			allErrs = append(allErrs, fmt.Errorf("error disabling userpass mount %q: %w", mountPath, err))
		}
	}

	return errors.Join(allErrs...)
}

func (i *Identity) GetTargetInfo() TargetInfo {
	return TargetInfo{
		method:     i.method,
		pathPrefix: i.pathPrefix,
	}
}

func (i *Identity) Flags(fs *flag.FlagSet) {}

func (i *Identity) createEntities(client *api.Client, accessors []string, aliasFill, aliasCap int, policyNames []string, polFill, polSize int) ([]string, error) {
	total := i.config.EntityCount
	mountPath := userpassMountPath(i.runID)

	// Sized to what later steps actually need: full slice when groups read any entity,
	// login pool only when only validation reads them.
	var entityIDs []string
	switch {
	case i.config.GroupCount > 0:
		entityIDs = make([]string, total)
	case i.loginUsers > 0:
		entityIDs = make([]string, i.loginUsers)
	}

	err := runPhase(i.logger, "entity population", identityConcurrency, total, func(idx int) error {
		name := objectName(i.mountName, "entity", i.runID, idx)

		body := map[string]any{
			"name": name,
		}
		if i.config.MetadataBytesPerEntity > 0 {
			body["metadata"] = i.metadata
		}
		if idx < polFill {
			body["policies"] = selectPolicyNames(policyNames, idx, polSize)
		}

		resp, err := client.Logical().Write("identity/entity", body)
		if err != nil {
			return fmt.Errorf("error creating identity entity %q: %w", name, err)
		}

		id, err := idFromResponse(resp)
		if err != nil {
			return fmt.Errorf("error reading identity entity id for %q: %w", name, err)
		}

		if idx < len(entityIDs) {
			entityIDs[idx] = id
		}

		if idx < aliasFill {
			for a := range aliasCap {
				// Alias 0 must match the userpass username (name) so that
				// validateLogin and the login workload resolve to the correct entity.
				// Additional aliases (slots 1..N) each land on their own mount
				// accessor so Vault's one-alias-per-entity-per-accessor constraint
				// is satisfied, and get a numeric suffix to keep names unique.
				aliasName := name
				if a > 0 {
					aliasName = name + "-" + strconv.Itoa(a)
				}
				if err := addEntityAlias(client, accessors[a], aliasName, id); err != nil {
					return err
				}
			}
		}
		if idx < i.loginUsers {
			if err := addUserpassUser(client, mountPath, name); err != nil {
				return err
			}
		}
		return nil
	}, "filled", aliasFill, "aliases_per_entity", aliasCap, "login_users", i.loginUsers, "pol_filled", polFill, "policies_per_entity", polSize)
	if err != nil {
		return entityIDs, err
	}

	return entityIDs, nil
}

func (i *Identity) createPolicies(client *api.Client) ([]string, error) {
	total := i.config.PolicyCount
	policyNames := make([]string, total)

	err := runPhase(i.logger, "policy population", identityConcurrency, total, func(idx int) error {
		name := objectName(i.mountName, "policy", i.runID, idx)
		_, err := client.Logical().Write("sys/policies/acl/"+name, map[string]any{
			"policy": `path "secret/*" { capabilities = ["read"] }`,
		})
		if err != nil {
			return fmt.Errorf("error creating policy %q: %w", name, err)
		}
		policyNames[idx] = name
		return nil
	}, "total", total)
	if err != nil {
		return policyNames, err
	}

	return policyNames, nil
}

func (i *Identity) createGroups(client *api.Client, entityIDs []string, groupFill, groupCap int, policyNames []string, polFill, polSize int) ([]string, error) {
	total := i.config.GroupCount
	groupIDs := make([]string, total)

	err := runPhase(i.logger, "group population", identityConcurrency, total, func(idx int) error {
		groupName := objectName(i.mountName, "group", i.runID, idx)
		var members []string
		if idx < groupFill {
			members = selectGroupMembers(entityIDs, idx, groupCap)
		}

		body := map[string]any{
			"name":              groupName,
			"type":              "internal",
			"member_entity_ids": members,
		}
		if idx < polFill {
			body["policies"] = selectPolicyNames(policyNames, idx, polSize)
		}

		// TODO: member_group_ids not written; nested groups require a second pass after group IDs are known.
		resp, err := client.Logical().Write("identity/group", body)
		if err != nil {
			return fmt.Errorf("error creating identity group %q: %w", groupName, err)
		}

		id, err := idFromResponse(resp)
		if err != nil {
			return fmt.Errorf("error reading identity group id for %q: %w", groupName, err)
		}

		groupIDs[idx] = id
		return nil
	}, "filled", groupFill, "members_per_group", groupCap)
	if err != nil {
		return groupIDs, err
	}

	return groupIDs, nil
}

func (i *Identity) validateLogins(client *api.Client, entityIDs []string) error {
	mountPath := userpassMountPath(i.runID)

	return runPhase(i.logger, "login resolution validation", identityConcurrency, i.loginUsers, func(idx int) error {
		name := objectName(i.mountName, "entity", i.runID, idx)
		return validateLogin(client, mountPath, name, entityIDs[idx])
	})
}
