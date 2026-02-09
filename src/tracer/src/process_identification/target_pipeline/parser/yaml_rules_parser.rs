use super::pipeline::{
    Dependencies, Pipeline, RuleRequirement, SpecializedRule, Step, Subworkflow, Task, Version,
};
use crate::utils::yaml::{yaml_from_str, Yaml, YamlExt, YamlFile};
use anyhow::{anyhow, bail, Result};
use std::sync::LazyLock;
use tracing::{error, warn};

static GLOBAL_DEPENDENCIES: LazyLock<Dependencies> = LazyLock::new(Dependencies::default);

pub fn load_pipelines_from_yamls(yaml_files: &[YamlFile]) -> Vec<Pipeline> {
    yaml_files
        .iter()
        .flat_map(|yaml_file| match yaml_file.load::<Pipeline>("pipelines") {
            Ok(pipelines) => pipelines,
            Err(e) => {
                error!("Error loading yaml file {:?}: {}", yaml_file, e);
                vec![]
            }
        })
        .collect()
}

impl TryFrom<Yaml> for Pipeline {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        let id = yaml.get_str("id")?;
        let description = yaml.get_opt_str("description")?;
        let repo = yaml.get_opt_str("repo")?;
        let language = yaml.get_opt_str("language")?;
        let version = yaml.get_opt::<Version>("version")?;

        // Load tasks and subworkflows
        let tasks = yaml.get_opt_vec::<Task>("tasks")?;
        let subworkflows = yaml.get_opt_vec::<Subworkflow>("subworkflows")?;

        // Create dependencies with parent = GLOBAL_DEPENDENCIES
        let dependencies = Dependencies::new(subworkflows, tasks, Some(&GLOBAL_DEPENDENCIES));

        // Validate tasks
        for task in dependencies.tasks.values() {
            task.validate()?;
        }

        let steps = yaml.get_opt_vec::<Step>("steps")?;
        let optional_steps = yaml.get_opt_vec::<Step>("optional_steps")?;

        Ok(Self {
            id,
            description,
            repo,
            language,
            version,
            steps,
            optional_steps,
            dependencies,
        })
    }
}

impl TryFrom<Yaml> for Version {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        Ok(Self {
            min: yaml.get_opt_str("min")?,
            max: yaml.get_opt_str("max")?,
            exact: yaml.get_opt_str("exact")?,
        })
    }
}

impl TryFrom<Yaml> for Task {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        let id = yaml.get_str("id")?;
        let description = yaml.get_opt_str("description")?;

        let rules = yaml.get_opt_vec::<RuleRequirement>("rules")?;
        let optional_rules = yaml.get_opt_vec::<RuleRequirement>("optional_rules")?;

        let specialized_rules = yaml.get_opt_vec::<SpecializedRule>("specialized_rules")?;

        // Backward compatibility for a misspelled field: optiohnal_specialized_rules
        let optional_specialized_rules =
            match yaml.get_opt_vec::<SpecializedRule>("optional_specialized_rules")? {
                Some(v) => Some(v),
                None => {
                    if let Some(v) =
                        yaml.get_opt_vec::<SpecializedRule>("optiohnal_specialized_rules")?
                    {
                        warn!("Field 'optiohnal_specialized_rules' is deprecated; please use 'optional_specialized_rules' instead.");
                        Some(v)
                    } else {
                        None
                    }
                }
            };

        Ok(Self {
            id,
            description,
            rules,
            optional_rules,
            specialized_rules,
            optional_specialized_rules,
        })
    }
}

impl TryFrom<Yaml> for RuleRequirement {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        // Backwards compatibility: a rule can be either a string or an object.
        if let Some(name) = yaml.as_str() {
            return Ok(Self {
                name: name.to_string(),
                weight: 1.0,
                count: 1,
            });
        }

        let name = yaml
            .as_hash()
            .and_then(|h| h.get(&Yaml::String("name".to_string())))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("RuleRequirement must have a 'name' field"))?
            .to_string();

        let weight = match yaml.get_opt_f64("weight")? {
            Some(w) => {
                if w < 0.0 {
                    bail!("RuleRequirement weight must be >= 0.0 (got {w})");
                }
                w
            }
            None => 1.0,
        };

        let count = match yaml.get_opt_usize("count")? {
            Some(c) => {
                if c < 1 {
                    bail!("RuleRequirement count must be >= 1 (got {c})");
                }
                c
            }
            None => 1,
        };

        Ok(Self { name, weight, count })
    }
}

impl TryFrom<Yaml> for SpecializedRule {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        let name = yaml.get_str("name")?;
        let condition = crate::process_identification::target_process::parser::conditions::Condition::try_from(yaml.required("condition")?)?;

        let weight = match yaml.get_opt_f64("weight")? {
            Some(w) => {
                if w < 0.0 {
                    bail!("SpecializedRule weight must be >= 0.0 (got {w})");
                }
                w
            }
            None => 1.0,
        };

        let count = match yaml.get_opt_usize("count")? {
            Some(c) => {
                if c < 1 {
                    bail!("SpecializedRule count must be >= 1 (got {c})");
                }
                c
            }
            None => 1,
        };

        Ok(Self {
            name,
            condition,
            weight,
            count,
        })
    }
}

impl TryFrom<Yaml> for Subworkflow {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        Ok(Self {
            id: yaml.get_str("id")?,
            description: yaml.get_opt_str("description")?,
            steps: yaml.get_opt_vec::<Step>("steps")?,
            optional_steps: yaml.get_opt_vec::<Step>("optional_steps")?
        })
    }
}

impl TryFrom<Yaml> for Step {
    type Error = anyhow::Error;

    fn try_from(yaml: Yaml) -> Result<Self> {
        if let Some(task) = yaml.get_opt_str("task")? {
            return Ok(Step::Task(task));
        }
        if let Some(task) = yaml.get_opt_str("optional_task")? {
            return Ok(Step::OptionalTask(task));
        }
        if let Some(subworkflow) = yaml.get_opt_str("subworkflow")? {
            return Ok(Step::Subworkflow(subworkflow));
        }
        if let Some(subworkflow) = yaml.get_opt_str("optional_subworkflow")? {
            return Ok(Step::OptionalSubworkflow(subworkflow));
        }
        if let Some(and) = yaml.get_opt_vec::<Step>("and")? {
            return Ok(Step::And(and));
        }
        if let Some(or) = yaml.get_opt_vec::<Step>("or")? {
            return Ok(Step::Or(or));
        }

        bail!("Invalid step: {:?}", yaml)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions_sorted::assert_eq;

    const PIPELINE_YAML_PATH: &[YamlFile] = &[YamlFile::from_src_path(
        "src/process_identification/target_pipeline/parser/test_data/tracer.pipelines.yml",
    )];

    #[test]
    fn test_load_pipelines_from_yaml_from_file() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);

        // Should load the pipeline
        assert_eq!(pipelines.len(), 1);

        let pipeline = &pipelines[0];
        assert_eq!(pipeline.id, "nf-core/rnaseq");
        assert_eq!(
            pipeline.description,
            Some("nf-core/rnaseq is a bioinformatics analysis pipeline used for RNA sequencing data.".to_string())
        );
        assert_eq!(pipeline.language, Some("nextflow".to_string()));
        assert_eq!(
            pipeline.repo,
            Some("https://github.com/nf-core/rnaseq".to_string())
        );

        // Test version
        assert!(pipeline.version.is_some());
        let version = pipeline.version.as_ref().unwrap();
        assert_eq!(version.min, Some("3.8.1".to_string()));
        assert_eq!(version.max, None);
        assert_eq!(version.exact, None);

        // Test tasks
        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GTF"));
        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GFF"));
        assert!(pipeline.dependencies.tasks.contains_key("GFFREAD"));
        assert!(pipeline.dependencies.tasks.contains_key("STAR_GENOMEGENERATE"));
        assert!(pipeline.dependencies.tasks.contains_key("BBMAP_BBSPLIT"));

        // Test subworkflows
        assert!(pipeline.dependencies.subworkflows.contains_key("PREPARE_GENOME"));
    }

    #[test]
    fn test_parse_weighted_rule() {
        let yaml = yaml_from_str(
            r#"
name: test_rule
weight: 2.5
count: 3
"#,
        )
        .unwrap();

        let rule: RuleRequirement = yaml.try_into().unwrap();
        assert_eq!(rule.name, "test_rule");
        assert_eq!(rule.weight, 2.5);
        assert_eq!(rule.count, 3);
    }

    #[test]
    fn test_parse_integer_weight() {
        let yaml = yaml_from_str(
            r#"
name: test_rule
weight: 2
count: 1
"#,
        )
        .unwrap();

        let rule: RuleRequirement = yaml.try_into().unwrap();
        assert_eq!(rule.name, "test_rule");
        assert_eq!(rule.weight, 2.0);
        assert_eq!(rule.count, 1);
    }

    #[test]
    fn test_parse_rule_count_boundaries() {
        // count must be >= 1
        let yaml = yaml_from_str(
            r#"
name: test_rule
count: 0
"#,
        )
        .unwrap();

        let result: Result<RuleRequirement> = yaml.try_into();
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_rule_string_list() {
        // Parser-level regression test: ensure string-only entries upgrade to RuleRequirement objects.
        let yaml = yaml_from_str(
            r#"
- test_rule
"#,
        )
        .unwrap();

        let rules: Vec<RuleRequirement> = match yaml {
            Yaml::Array(arr) => arr.into_iter().map(|y| y.try_into().unwrap()).collect(),
            _ => panic!("Expected array"),
        };
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "test_rule");
        assert_eq!(rules[0].weight, 1.0);
        assert_eq!(rules[0].count, 1);
    }

    #[test]
    fn test_parse_cardinality_field() {
        // Ensure the cardinality field (`count`) is parsed and validated as expected.
        let yaml = yaml_from_str(
            r#"
name: cardinal_rule
count: 4
"#,
        )
        .unwrap();

        let rule: RuleRequirement = yaml.try_into().unwrap();
        assert_eq!(rule.name, "cardinal_rule");
        assert_eq!(rule.weight, 1.0);
        assert_eq!(rule.count, 4);
    }

    #[test]
    fn test_parse_weight_field() {
        // Ensure the weight field is parsed and validated (including integer literal input).
        let yaml = yaml_from_str(
            r#"
name: weighted_rule
weight: 10.0
"#,
        )
        .unwrap();

        let rule: RuleRequirement = yaml.try_into().unwrap();
        assert_eq!(rule.name, "weighted_rule");
        assert_eq!(rule.weight, 10.0);
        assert_eq!(rule.count, 1);
    }

    #[test]
    fn test_ambiguity_tiebreaker() {
        // Parser-level placeholder; actual tie-breaking behavior lives in pipeline_manager.rs tests.
        let embedded_yaml = r#"
pipelines:
  - id: tie-pipeline
    tasks:
      - id: A
        rules:
          - a
      - id: B
        rules:
          - b
    steps:
      - task: A
"#;

        let pipelines = load_pipelines_from_yamls(&[YamlFile::from_embedded_str(embedded_yaml)]);
        assert_eq!(pipelines.len(), 1);
        let pipeline = &pipelines[0];
        assert!(pipeline.dependencies.tasks.contains_key("A"));
        assert!(pipeline.dependencies.tasks.contains_key("B"));
    }

    // ---------------------------------------------------------------------
    // Restored integration-style tests (previously deleted in the refactor)
    // ---------------------------------------------------------------------

    #[test]
    fn test_pipeline_steps() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        let pipeline = &pipelines[0];

        // Test main pipeline steps
        assert!(pipeline.steps.is_some());
        let steps = pipeline.steps.as_ref().unwrap();
        assert_eq!(steps.len(), 1);

        // First step should be a subworkflow
        match &steps[0] {
            Step::Subworkflow(id) => assert_eq!(id, "PREPARE_GENOME"),
            _ => panic!("Expected Subworkflow step"),
        }

        // Test optional steps
        assert!(pipeline.optional_steps.is_some());
        let optional_steps = pipeline.optional_steps.as_ref().unwrap();
        assert_eq!(optional_steps.len(), 1);

        // Optional step should be an optional task
        match &optional_steps[0] {
            Step::OptionalTask(id) => assert_eq!(id, "BBMAP_BBSPLIT"),
            _ => panic!("Expected OptionalTask step"),
        }
    }

    #[test]
    fn test_pipeline_subworkflows() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        let pipeline = &pipelines[0];

        // Test subworkflows
        assert!(pipeline.dependencies.subworkflows.contains_key("PREPARE_GENOME"));

        let prepare_genome = pipeline
            .dependencies
            .subworkflows
            .get("PREPARE_GENOME")
            .unwrap();
        assert_eq!(prepare_genome.id, "PREPARE_GENOME");
        assert_eq!(
            prepare_genome.description,
            Some("Prepare the genome for alignment.".to_string())
        );

        // Steps in PREPARE_GENOME
        assert!(prepare_genome.steps.is_some());
        let steps = prepare_genome.steps.as_ref().unwrap();
        assert_eq!(steps.len(), 1);

        // The first step is the OR block defined in the fixture: it contains the GUNZIP_GTF task,
        // an AND block (GUNZIP_GFF + GFFREAD), and the STAR_GENOMEGENERATE task.
        match &steps[0] {
            Step::Or(or_steps) => {
                assert!(!or_steps.is_empty());
            }
            _ => panic!("Expected Or step in PREPARE_GENOME"),
        }
    }

    #[test]
    fn test_pipeline_tasks() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        let pipeline = &pipelines[0];

        // Test tasks
        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GTF"));
        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GFF"));
        assert!(pipeline.dependencies.tasks.contains_key("GFFREAD"));

        // Test GUNZIP_GTF task
        let gunzip_gtf = pipeline.dependencies.tasks.get("GUNZIP_GTF").unwrap();
        assert_eq!(gunzip_gtf.id, "GUNZIP_GTF");
        assert_eq!(
            gunzip_gtf.description,
            Some("Unzip the GTF file.".to_string())
        );
        assert_eq!(
            gunzip_gtf.rules,
            Some(vec![RuleRequirement {
                name: "gunzip_gtf".into(),
                weight: 1.0,
                count: 1
            }])
        );

        // Test GUNZIP_GFF task
        let gunzip_gff = pipeline.dependencies.tasks.get("GUNZIP_GFF").unwrap();
        assert_eq!(gunzip_gff.id, "GUNZIP_GFF");
        assert_eq!(
            gunzip_gff.description,
            Some("Unzip the GFF file.".to_string())
        );
        assert_eq!(
            gunzip_gff.rules,
            Some(vec![RuleRequirement {
                name: "gunzip_gff".into(),
                weight: 1.0,
                count: 1
            }])
        );

        // Test GFFREAD task
        let gffread = pipeline.dependencies.tasks.get("GFFREAD").unwrap();
        assert_eq!(gffread.id, "GFFREAD");
        assert_eq!(gffread.description, Some("Read the GFF file.".to_string()));
        assert_eq!(
            gffread.rules,
            Some(vec![RuleRequirement {
                name: "gffread".into(),
                weight: 1.0,
                count: 1
            }])
        );
    }

    #[test]
    fn test_pipeline_dependencies_structure() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        let pipeline = &pipelines[0];

        // Test that dependencies are properly structured
        assert_eq!(pipeline.dependencies.subworkflows.len(), 1);
        assert_eq!(pipeline.dependencies.tasks.len(), 5);

        // Test that parent dependencies are set (should be GLOBAL_DEPENDENCIES)
        assert!(pipeline.dependencies.parent.is_some());
    }

    #[test]
    fn test_load_pipelines_from_yaml_with_embedded_yaml() {
        let embedded_yaml = r#"
pipelines:
  - id: test-pipeline
    description: Test pipeline for unit testing
    language: test
    version:
      min: "1.0.0"
      max: "2.0.0"
    tasks:
      - id: TEST_TASK
        description: A test task
        rules:
          - test_rule
      - id: TEST_TASK_2
        description: Another test task
        rules:
          - test_rule_2
    subworkflows:
      - id: TEST_SUBWORKFLOW
        description: A test subworkflow
        steps:
          - task: TEST_TASK
    steps:
      - subworkflow: TEST_SUBWORKFLOW
      - task: TEST_TASK_2
"#;

        let pipelines = load_pipelines_from_yamls(&[YamlFile::from_embedded_str(embedded_yaml)]);

        // Should load the embedded pipeline
        assert_eq!(pipelines.len(), 1);

        let pipeline = &pipelines[0];
        assert_eq!(pipeline.id, "test-pipeline");
        assert_eq!(
            pipeline.description,
            Some("Test pipeline for unit testing".to_string())
        );
        assert_eq!(pipeline.language, Some("test".to_string()));

        // Test version
        assert!(pipeline.version.is_some());
        let version = pipeline.version.as_ref().unwrap();
        assert_eq!(version.min, Some("1.0.0".to_string()));
        assert_eq!(version.max, Some("2.0.0".to_string()));
        assert_eq!(version.exact, None);

        // Test tasks
        assert!(pipeline.dependencies.tasks.contains_key("TEST_TASK"));
        assert!(pipeline.dependencies.tasks.contains_key("TEST_TASK_2"));

        let task1 = pipeline.dependencies.tasks.get("TEST_TASK").unwrap();
        assert_eq!(task1.id, "TEST_TASK");
        assert_eq!(task1.description, Some("A test task".to_string()));
        assert_eq!(
            task1.rules,
            Some(vec![RuleRequirement {
                name: "test_rule".into(),
                weight: 1.0,
                count: 1
            }])
        );

        let task2 = pipeline.dependencies.tasks.get("TEST_TASK_2").unwrap();
        assert_eq!(task2.id, "TEST_TASK_2");
        assert_eq!(task2.description, Some("Another test task".to_string()));
        assert_eq!(
            task2.rules,
            Some(vec![RuleRequirement {
                name: "test_rule_2".into(),
                weight: 1.0,
                count: 1
            }])
        );

        // Test subworkflows
        assert!(pipeline
            .dependencies
            .subworkflows
            .contains_key("TEST_SUBWORKFLOW"));
        let subworkflow = pipeline
            .dependencies
            .subworkflows
            .get("TEST_SUBWORKFLOW")
            .unwrap();
        assert_eq!(subworkflow.id, "TEST_SUBWORKFLOW");
        assert_eq!(
            subworkflow.description,
            Some("A test subworkflow".to_string())
        );

        // Test steps
        assert!(pipeline.steps.is_some());
        let steps = pipeline.steps.as_ref().unwrap();
        assert_eq!(steps.len(), 2);

        match &steps[0] {
            Step::Subworkflow(id) => assert_eq!(id, "TEST_SUBWORKFLOW"),
            _ => panic!("Expected subworkflow step"),
        }
        match &steps[1] {
            Step::Task(id) => assert_eq!(id, "TEST_TASK_2"),
            _ => panic!("Expected task step"),
        }
    }

    #[test]
    fn test_load_pipelines_from_yaml_with_complex_steps() {
        let embedded_yaml = r#"
pipelines:
  - id: complex-pipeline
    description: Pipeline with complex step structures
    tasks:
      - id: TASK_A
        rules:
          - rule_a
      - id: TASK_B
        rules:
          - rule_b
      - id: TASK_C
        rules:
          - rule_c
    steps:
      - and:
          - task: TASK_A
          - or:
              - task: TASK_B
              - task: TASK_C
"#;

        let pipelines = load_pipelines_from_yamls(&[YamlFile::from_embedded_str(embedded_yaml)]);
        assert_eq!(pipelines.len(), 1);

        let pipeline = &pipelines[0];
        assert!(pipeline.steps.is_some());
        let steps = pipeline.steps.as_ref().unwrap();
        assert_eq!(steps.len(), 1);

        match &steps[0] {
            Step::And(and_steps) => {
                assert_eq!(and_steps.len(), 2);
                match &and_steps[0] {
                    Step::Task(id) => assert_eq!(id, "TASK_A"),
                    _ => panic!("Expected TASK_A"),
                }
                match &and_steps[1] {
                    Step::Or(or_steps) => {
                        assert_eq!(or_steps.len(), 2);
                    }
                    _ => panic!("Expected OR step"),
                }
            }
            _ => panic!("Expected AND step"),
        }

        // Ensure tasks parsed
        let task_a = pipeline.dependencies.tasks.get("TASK_A").unwrap();
        assert_eq!(
            task_a.rules,
            Some(vec![RuleRequirement {
                name: "rule_a".into(),
                weight: 1.0,
                count: 1
            }])
        );
    }
}
