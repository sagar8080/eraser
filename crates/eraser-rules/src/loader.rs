use crate::schema::{Category, RuleYaml, RulepackYaml, Severity, SUPPORTED_SCHEMA_VERSION};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("unsupported schema_version: {0} (supported: {1})")]
    UnsupportedSchema(u32, u32),
    #[error("duplicate rule id `{0}` in pack `{1}`")]
    DuplicateRuleId(String, String),
    #[error("invalid pack: {0}")]
    InvalidPack(String),
    #[error("invalid glob `{0}`: {1}")]
    InvalidGlob(String, String),
    #[error("invalid regex for rule `{0}`: {1}")]
    InvalidRegex(String, String),
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub pack_id: String,
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub regex: Regex,
    pub include: GlobSet,
    /// When `None`, nothing is excluded by glob.
    pub exclude: Option<GlobSet>,
    pub max_blob_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct CompiledPack {
    pub id: String,
    pub version: Option<String>,
    pub title: Option<String>,
    pub rules: Vec<CompiledRule>,
}

fn build_globset(patterns: &[String], ctx: &str) -> Result<GlobSet, RulesError> {
    let mut builder = GlobSetBuilder::new();
    if patterns.is_empty() {
        builder.add(
            Glob::new("**/*").map_err(|e| RulesError::InvalidGlob(ctx.into(), e.to_string()))?,
        );
    } else {
        for p in patterns {
            let g = Glob::new(p).map_err(|e| RulesError::InvalidGlob(p.clone(), e.to_string()))?;
            builder.add(g);
        }
    }
    builder
        .build()
        .map_err(|e| RulesError::InvalidGlob(ctx.into(), e.to_string()))
}

pub fn load_pack_from_str(pack_yaml: &str) -> Result<CompiledPack, RulesError> {
    let parsed: RulepackYaml = serde_yaml::from_str(pack_yaml)
        .map_err(|e| RulesError::InvalidPack(format!("YAML parse: {e}")))?;
    if parsed.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(RulesError::UnsupportedSchema(
            parsed.schema_version,
            SUPPORTED_SCHEMA_VERSION,
        ));
    }
    compile_pack(parsed)
}

fn compile_pack(parsed: RulepackYaml) -> Result<CompiledPack, RulesError> {
    let pack_id = parsed.id.clone();
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut rules = Vec::new();
    for r in parsed.rules {
        if seen.insert(r.id.clone(), ()).is_some() {
            return Err(RulesError::DuplicateRuleId(r.id, pack_id));
        }
        rules.push(compile_rule(&pack_id, r)?);
    }
    Ok(CompiledPack {
        id: parsed.id,
        version: parsed.version,
        title: parsed.title,
        rules,
    })
}

fn compile_rule(pack_id: &str, r: RuleYaml) -> Result<CompiledRule, RulesError> {
    let regex = Regex::new(&r.regex)
        .map_err(|e| RulesError::InvalidRegex(format!("{pack_id}/{}", r.id), e.to_string()))?;
    let include = build_globset(&r.paths_include, "paths_include")?;
    let exclude = if r.paths_exclude.is_empty() {
        None
    } else {
        Some(build_globset(&r.paths_exclude, "paths_exclude")?)
    };
    Ok(CompiledRule {
        pack_id: pack_id.to_string(),
        id: r.id,
        category: r.category,
        severity: r.severity,
        tags: r.tags,
        description: r.description,
        regex,
        include,
        exclude,
        max_blob_bytes: r.max_blob_bytes,
    })
}

#[derive(Debug, Default, Clone)]
pub struct RulesEngine {
    pub packs: Vec<CompiledPack>,
}

impl RulesEngine {
    pub fn from_packs(packs: Vec<CompiledPack>) -> Self {
        Self { packs }
    }

    pub fn all_rules(&self) -> impl Iterator<Item = &CompiledRule> {
        self.packs.iter().flat_map(|p| p.rules.iter())
    }

    pub fn filter_packs<'a>(
        &'a self,
        only: Option<&'a [String]>,
        except: Option<&'a [String]>,
    ) -> impl Iterator<Item = &'a CompiledRule> + 'a {
        self.all_rules().filter(move |r| {
            let pid = r.pack_id.as_str();
            if let Some(list) = only {
                if !list.is_empty() && !list.iter().any(|x| x == pid) {
                    return false;
                }
            }
            if let Some(list) = except {
                if list.iter().any(|x| x == pid) {
                    return false;
                }
            }
            true
        })
    }
}
