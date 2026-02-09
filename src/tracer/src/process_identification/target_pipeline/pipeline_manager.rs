use crate::process_identification::target_pipeline::parser::pipeline::{
    Dependencies, Pipeline, Step, Task,
};
use crate::process_identification::target_pipeline::parser::yaml_rules_parser::load_pipelines_from_yamls;
use crate::process_identification::target_process::target::Target;
use crate::process_identification::target_process::target_match::MatchType;
use crate::process_identification::types::process_identity::ProcessIdentity;
use crate::utils::workdir::TRACER_WORK_DIR;
use crate::utils::yaml::YamlFile;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use tracer_ebpf::ebpf_trigger::ProcessStartTrigger;
use tracing::{error, trace};

pub const TASK_SCORE_THRESHOLD: f64 = 0.9;

/// A task that is matched to a set of processes that have been started.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskMatch {
    /// The ID of the task that was matched - this is used for labeling the process group in the UI.
    pub id: String,
    /// The description of the task that was matched.
    pub description: Option<String>,
    /// The PID of the parent process associated with the task
    pub pid: usize,
    /// The PIDs that have been matched to this task.
    pub child_pids: Vec<usize>,
    /// The score of the task that was matched.
    pub score: f64,
    /// Total matched weight.
    pub matched_weight: f64,
}

impl std::fmt::Display for TaskMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TaskMatch(id: {}, description: {:?}, pids: {:?}, score: {})",
            self.id, self.description, self.child_pids, self.score
        )
    }
}

pub struct TargetPipelineManager {
    _pipelines: Vec<Pipeline>,
    /// The set of tasks and their associated rules
    tasks: Tasks,
    /// The candidate matches for each task
    candidate_matches: HashMap<usize, Vec<CandidateMatch>>,
    /// The best match for each task
    best_match: HashMap<usize, TaskMatch>,
    /// Mapping of process identity to the rule that matched it
    pid_to_process: HashMap<ProcessIdentity, ProcessRule>,
}

impl TargetPipelineManager {
    pub fn new(rule_files: &[YamlFile], _targets: &[Target]) -> Result<Self> {
        let pipelines = load_pipelines_from_yamls(rule_files);
        let mut tasks = Tasks::default();
        for pipeline in pipelines.iter() {
            let dependencies = &pipeline.dependencies;
            if let Some(steps) = &pipeline.steps {
                tasks.add_steps(steps, dependencies, false)?;
            }
            if let Some(steps) = &pipeline.optional_steps {
                tasks.add_steps(steps, dependencies, true)?;
            }
        }
        Ok(Self {
            _pipelines: pipelines,
            tasks,
            candidate_matches: HashMap::new(),
            best_match: HashMap::new(),
            pid_to_process: HashMap::new(),
        })
    }

    /// Registers a process with the pipeline manager.
    ///
    /// The `task_pid` is the PID of the parent task that started the process - all processes
    /// belonging to the same tasks should have the same parent PID.
    ///
    /// The process PID is associated with all candidate tasks that include the matched target
    /// (if any, falling back to the process's command name). Each candidate is scored based on
    /// weighted + cardinality requirements. If any candidate's score rises above the match
    /// threshold after adding the process, then the best matching task is returned.
    pub fn register_process(
        &mut self,
        process: &ProcessStartTrigger,
        task_pid: usize,
        matched_target: Option<&String>,
    ) -> Option<TaskMatch> {
        let identity = ProcessIdentity::from_process(process);

        if self.pid_to_process.contains_key(&identity) {
            trace!(
                "Process identity (pid={}, started_at={}) is already registered",
                identity.pid,
                identity.started_at
            );
            return None;
        };

        // the rule name to use for matching to task rules
        let (rule, matched) = if let Some(display_name) = matched_target {
            (display_name, true)
        } else {
            (&process.comm, false)
        };

        // update candidate matches with the child pid
        let tasks = &self.tasks;

        self.candidate_matches
            .entry(task_pid)
            .and_modify(|candidates| {
                for candidate in candidates.iter_mut() {
                    candidate.add_process(identity.clone(), rule, matched, process);
                }
            })
            .or_insert_with(|| {
                tasks.find_candidates(rule)
                    .into_iter()
                    .map(|task| {
                        let mut candidate = CandidateMatch::new(task.clone(), task_pid);
                        candidate.add_process(identity.clone(), rule, matched, process);
                        candidate
                    })
                    .collect()
            });

        // Determine best match for this task_pid.
        let candidates = self.candidate_matches.get_mut(&task_pid)?;

        if candidates.is_empty() {
            self.candidate_matches.remove(&task_pid);
            self.best_match.remove(&task_pid);
            return None;
        }

        // Only track the process identity after confirming at least one candidate exists.
        // This preserves the original semantic: processes with zero candidates are not
        // permanently claimed, so they won't block future registrations.
        self.pid_to_process.insert(
            identity.clone(),
            ProcessRule {
                rule_name: rule.to_string(),
                matched_target: matched,
            },
        );

        let best = find_best_match(candidates)?;

        let match_result = if best.score > TASK_SCORE_THRESHOLD {
            let result = best.to_task_match(&self.pid_to_process);
            self.best_match.insert(task_pid, result.clone());
            Some(result)
        } else {
            None
        };

        self.record_task_match(rule, identity.pid, task_pid, match_result.as_ref());

        match_result
    }

    fn record_task_match(
        &self,
        rule: &str,
        pid: usize,
        task_pid: usize,
        best_match: Option<&TaskMatch>,
    ) {
        if let Err(e) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&TRACER_WORK_DIR.step_matches_file)
            .and_then(|mut file| {
                let log_line = format!("{} | {} | {} | {:?}\n", rule, pid, task_pid, best_match);
                file.write_all(log_line.as_bytes())?;
                Ok(())
            })
        {
            error!("Failed to write task match log: {}", e);
        }
    }

    /// Returns best match for a task_pid if it exists.
    pub fn get_best_match(&self, task_pid: usize) -> Option<&TaskMatch> {
        self.best_match.get(&task_pid)
    }

    /// Returns a map of matched task IDs to how many times each task was matched.
    pub fn matched_tasks(&self) -> HashMap<&str, usize> {
        self.best_match
            .values()
            .fold(HashMap::new(), |mut counts, m| {
                counts
                    .entry(m.id.as_str())
                    .and_modify(|count| *count += 1)
                    .or_insert(1);
                counts
            })
    }

    /// Serialize debug state for troubleshooting.
    pub fn dump_debug_state(&self) {
        let path = TRACER_WORK_DIR.resolve("pipeline_manager.debug.log");
        match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(mut f) => {
                let _ = writeln!(
                    f,
                    "best_match={:?}\ncandidate_matches={:?}\npid_to_process={:?}\n",
                    self.best_match, self.candidate_matches, self.pid_to_process
                );
            }
            Err(e) => error!("Failed to write debug state: {}", e),
        }
    }
}

impl Default for TargetPipelineManager {
    fn default() -> Self {
        const RULE_FILES: &[YamlFile] = &[YamlFile::from_embedded_str(include_str!(
            "yml_rules/tracer.pipelines.yml"
        ))];
        Self::new(RULE_FILES, &Vec::new()).expect("Failed to create default pipeline manager")
    }
}

#[derive(Debug, Clone)]
struct ProcessRule {
    rule_name: String,
    matched_target: bool,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    task: Task,
    task_pid: usize,

    // Matched processes per required rule name
    matched_rules: HashMap<String, Vec<ProcessIdentity>>,

    // Matched processes per optional rule name
    matched_optional_rules: HashMap<String, Vec<ProcessIdentity>>,

    // Specialized rules: name + matches
    matched_specialized_rules: HashMap<String, Vec<ProcessIdentity>>,
    matched_optional_specialized_rules: HashMap<String, Vec<ProcessIdentity>>,

    score: f64,
    matched_weight: f64,
    capacity: f64,
}

impl CandidateMatch {
    fn new(task: Task, task_pid: usize) -> Self {
        let (matched_weight, capacity) = Self::compute_weights(&task, &HashMap::new(), &HashMap::new(), &HashMap::new(), &HashMap::new());
        Self {
            task,
            task_pid,
            matched_rules: HashMap::new(),
            matched_optional_rules: HashMap::new(),
            matched_specialized_rules: HashMap::new(),
            matched_optional_specialized_rules: HashMap::new(),
            score: if capacity > 0.0 { matched_weight / capacity } else { 0.0 },
            matched_weight,
            capacity,
        }
    }

    fn add_process(
        &mut self,
        identity: ProcessIdentity,
        rule: &str,
        matched_target: bool,
        process: &ProcessStartTrigger,
    ) {
        // Match against required rules
        if let Some(reqs) = &self.task.rules {
            for req in reqs {
                if req.name == rule {
                    self.matched_rules
                        .entry(rule.to_string())
                        .or_default()
                        .push(identity.clone());
                }
            }
        }

        // Match against optional rules
        if let Some(reqs) = &self.task.optional_rules {
            for req in reqs {
                if req.name == rule {
                    self.matched_optional_rules
                        .entry(rule.to_string())
                        .or_default()
                        .push(identity.clone());
                }
            }
        }

        // Specialized rules are only considered matched if a target matched
        // AND the specialized rule's condition passes against the process.
        if matched_target {
            if let Some(specs) = &self.task.specialized_rules {
                for spec in specs {
                    if spec.name == rule {
                        // Evaluate the specialized rule's condition against the process
                        let condition_passes = match MatchType::try_from(spec.condition.clone()) {
                            Ok(match_type) => match_type.matches(process),
                            Err(_) => false,
                        };
                        if condition_passes {
                            self.matched_specialized_rules
                                .entry(rule.to_string())
                                .or_default()
                                .push(identity.clone());
                        }
                    }
                }
            }

            if let Some(specs) = &self.task.optional_specialized_rules {
                for spec in specs {
                    if spec.name == rule {
                        let condition_passes = match MatchType::try_from(spec.condition.clone()) {
                            Ok(match_type) => match_type.matches(process),
                            Err(_) => false,
                        };
                        if condition_passes {
                            self.matched_optional_specialized_rules
                                .entry(rule.to_string())
                                .or_default()
                                .push(identity.clone());
                        }
                    }
                }
            }
        }

        let (matched_weight, capacity) = Self::compute_weights(
            &self.task,
            &self.matched_rules,
            &self.matched_optional_rules,
            &self.matched_specialized_rules,
            &self.matched_optional_specialized_rules,
        );
        self.matched_weight = matched_weight;
        self.capacity = capacity;
        self.score = if capacity > 0.0 { matched_weight / capacity } else { 0.0 };
    }

    fn compute_weights(
        task: &Task,
        matched_rules: &HashMap<String, Vec<ProcessIdentity>>,
        matched_optional_rules: &HashMap<String, Vec<ProcessIdentity>>,
        matched_specialized_rules: &HashMap<String, Vec<ProcessIdentity>>,
        matched_optional_specialized_rules: &HashMap<String, Vec<ProcessIdentity>>,
    ) -> (f64, f64) {
        let mut matched_weight = 0.0;
        let mut capacity = 0.0;

        // Required rules contribute to both matched_weight and capacity.
        if let Some(reqs) = &task.rules {
            for req in reqs {
                capacity += req.weight;

                let observed = matched_rules.get(&req.name).map(|v| v.len()).unwrap_or(0);
                let capped = observed.min(req.count);
                matched_weight += (capped as f64 / req.count as f64) * req.weight;
            }
        }

        // Required specialized rules contribute to both matched_weight and capacity.
        if let Some(specs) = &task.specialized_rules {
            for spec in specs {
                capacity += spec.weight;

                let observed = matched_specialized_rules
                    .get(&spec.name)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let capped = observed.min(spec.count);
                matched_weight += (capped as f64 / spec.count as f64) * spec.weight;
            }
        }

        // Optional rules contribute to matched_weight only (bonus), NOT to capacity.
        if let Some(reqs) = &task.optional_rules {
            for req in reqs {
                let observed = matched_optional_rules.get(&req.name).map(|v| v.len()).unwrap_or(0);
                let capped = observed.min(req.count);
                matched_weight += (capped as f64 / req.count as f64) * req.weight;
            }
        }

        // Optional specialized rules contribute to matched_weight only (bonus), NOT to capacity.
        if let Some(specs) = &task.optional_specialized_rules {
            for spec in specs {
                let observed = matched_optional_specialized_rules
                    .get(&spec.name)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let capped = observed.min(spec.count);
                matched_weight += (capped as f64 / spec.count as f64) * spec.weight;
            }
        }

        (matched_weight, capacity)
    }

    fn to_task_match(&self, pid_to_process: &HashMap<ProcessIdentity, ProcessRule>) -> TaskMatch {
        // Collect all matched identities (required+optional+specialized+optional_specialized),
        // dedupe by pid for UI output, and sort by started_at to keep stable output.
        let mut all: Vec<ProcessIdentity> = vec![];

        for v in self.matched_rules.values() {
            all.extend(v.iter().cloned());
        }
        for v in self.matched_optional_rules.values() {
            all.extend(v.iter().cloned());
        }
        for v in self.matched_specialized_rules.values() {
            all.extend(v.iter().cloned());
        }
        for v in self.matched_optional_specialized_rules.values() {
            all.extend(v.iter().cloned());
        }

        all.sort_by(|a, b| a.started_at.cmp(&b.started_at));

        let mut seen_pids = HashSet::<usize>::new();
        let mut child_pids = vec![];
        for identity in all {
            if seen_pids.insert(identity.pid) {
                // Only include if this identity is registered (sanity)
                if pid_to_process.contains_key(&identity) {
                    child_pids.push(identity.pid);
                }
            }
        }

        TaskMatch {
            id: self.task.id.clone(),
            description: self.task.description.clone(),
            pid: self.task_pid,
            child_pids,
            score: self.score,
            matched_weight: self.matched_weight,
        }
    }
}

fn find_best_match(candidates: &mut [CandidateMatch]) -> Option<&CandidateMatch> {
    if candidates.is_empty() {
        return None;
    }
    // Tie-breaking order:
    // 1) score desc
    // 2) matched_weight desc
    // 3) capacity desc
    // 4) id asc
    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| {
                b.matched_weight
                    .partial_cmp(&a.matched_weight)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.capacity
                    .partial_cmp(&a.capacity)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.task.id.cmp(&b.task.id))
    });

    Some(&candidates[0])
}

#[derive(Debug, Default)]
struct Tasks {
    // required tasks
    tasks: HashMap<String, Task>,
    // optional tasks
    optional_tasks: HashMap<String, Task>,
}

impl Tasks {
    fn add_steps(&mut self, steps: &[Step], dependencies: &Dependencies, optional: bool) -> Result<()> {
        for step in steps {
            match step {
                Step::Task(id) => {
                    if let Some(task) = dependencies.get_task(id) {
                        self.insert_task(id, task, optional);
                    }
                }
                Step::OptionalTask(id) => {
                    if let Some(task) = dependencies.get_task(id) {
                        self.insert_task(id, task, true);
                    }
                }
                Step::Subworkflow(id) => {
                    if let Some(sub) = dependencies.get_subworkflow(id) {
                        if let Some(sub_steps) = &sub.steps {
                            self.add_steps(sub_steps, dependencies, optional)?;
                        }
                        if let Some(sub_steps) = &sub.optional_steps {
                            self.add_steps(sub_steps, dependencies, true)?;
                        }
                    }
                }
                Step::OptionalSubworkflow(id) => {
                    if let Some(sub) = dependencies.get_subworkflow(id) {
                        if let Some(sub_steps) = &sub.steps {
                            self.add_steps(sub_steps, dependencies, true)?;
                        }
                        if let Some(sub_steps) = &sub.optional_steps {
                            self.add_steps(sub_steps, dependencies, true)?;
                        }
                    }
                }
                Step::And(steps) | Step::Or(steps) => self.add_steps(steps, dependencies, optional)?,
            }
        }
        Ok(())
    }

    /// Insert a task into the appropriate bucket based on the optional context.
    /// A required path always overrides a prior optional discovery.
    /// An optional path never downgrades an already-required task.
    fn insert_task(&mut self, id: &String, task: &Task, optional: bool) {
        if optional {
            if !self.tasks.contains_key(id) {
                self.optional_tasks.entry(id.clone()).or_insert_with(|| task.clone());
            }
        } else {
            self.optional_tasks.remove(id);
            self.tasks.entry(id.clone()).or_insert_with(|| task.clone());
        }
    }

    fn find_candidates(&self, rule: &str) -> Vec<&Task> {
        let mut candidates: Vec<&Task> = vec![];

        for task in self.tasks.values() {
            if task
                .rules
                .as_ref()
                .map(|reqs| reqs.iter().any(|r| r.name == rule))
                .unwrap_or(false)
                || task
                    .optional_rules
                    .as_ref()
                    .map(|reqs| reqs.iter().any(|r| r.name == rule))
                    .unwrap_or(false)
                || task
                    .specialized_rules
                    .as_ref()
                    .map(|specs| specs.iter().any(|s| s.name == rule))
                    .unwrap_or(false)
                || task
                    .optional_specialized_rules
                    .as_ref()
                    .map(|specs| specs.iter().any(|s| s.name == rule))
                    .unwrap_or(false)
            {
                candidates.push(task);
            }
        }

        // Optional tasks are candidates too, but lower priority (still can win by scoring/tie-break).
        for task in self.optional_tasks.values() {
            if task
                .rules
                .as_ref()
                .map(|reqs| reqs.iter().any(|r| r.name == rule))
                .unwrap_or(false)
                || task
                    .optional_rules
                    .as_ref()
                    .map(|reqs| reqs.iter().any(|r| r.name == rule))
                    .unwrap_or(false)
                || task
                    .specialized_rules
                    .as_ref()
                    .map(|specs| specs.iter().any(|s| s.name == rule))
                    .unwrap_or(false)
                || task
                    .optional_specialized_rules
                    .as_ref()
                    .map(|specs| specs.iter().any(|s| s.name == rule))
                    .unwrap_or(false)
            {
                candidates.push(task);
            }
        }

        candidates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_identification::target_pipeline::parser::pipeline::RuleRequirement;
    use chrono::{TimeZone, Utc};
    use crate::process_identification::target_process::target::Target;
    use crate::process_identification::target_process::target_match::MatchType;
    use pretty_assertions_sorted::assert_eq;
    use rstest::*;
    use tracer_ebpf::ebpf_trigger::ProcessStartTrigger;

    const PIPELINE_YAML_PATH: &[YamlFile] = &[YamlFile::from_src_path(
        "src/process_identification/target_pipeline/parser/test_data/tracer.pipelines.yml",
    )];

    fn find_target_by_display_name<'a>(targets: &'a [Target], display_name: &str) -> Option<&'a Target> {
        targets.iter().find(|t| t.display_name() == display_name)
    }

    fn create_process_trigger(comm: &str, pid: usize, ppid: usize) -> ProcessStartTrigger {
        // Deterministic timestamp: derived from PID so tests don't depend on wall-clock time.
        let started_at = Utc.timestamp_opt(pid as i64, 0).unwrap();

        // Best-effort parsing: comm is the executable name (first token), command_string is the full string.
        let exe = comm.split_whitespace().next().unwrap_or(comm).to_string();
        let argv: Vec<String> = comm.split_whitespace().map(|s| s.to_string()).collect();

        ProcessStartTrigger {
            pid,
            ppid,
            comm: exe,
            argv,
            command_string: comm.to_string(),
            started_at,
        }
    }

    #[fixture]
    fn test_targets() -> Vec<Target> {
        vec![
            Target::with_display_name(
                MatchType::CommandContains("gzip -cd".to_string()),
                "gunzip_gtf".to_string(),
            ),
            Target::with_display_name(
                MatchType::CommandContains("gzip -cd".to_string()),
                "gunzip_gff".to_string(),
            ),
            Target::with_display_name(
                MatchType::CommandContains("gffread".to_string()),
                "gffread".to_string(),
            ),
            Target::with_display_name(
                MatchType::CommandContains("STAR".to_string()),
                "star_preparegenome".to_string(),
            ),
            Target::with_display_name(
                MatchType::CommandContains("bbsplit.sh".to_string()),
                "bbmap_bbsplit".to_string(),
            ),
        ]
    }

    #[fixture]
    fn pipeline_manager(test_targets: Vec<Target>) -> TargetPipelineManager {
        TargetPipelineManager::new(PIPELINE_YAML_PATH, &test_targets).unwrap()
    }

    #[rstest]
    fn test_load_pipelines_from_yaml_from_file(test_targets: Vec<Target>) {
        let pipeline_manager = TargetPipelineManager::new(PIPELINE_YAML_PATH, &test_targets).unwrap();
        assert_eq!(pipeline_manager._pipelines.len(), 1);
    }

    #[test]
    fn test_pipeline_tasks() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        assert!(!pipelines.is_empty());
        let pipeline = &pipelines[0];

        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GTF"));
        assert!(pipeline.dependencies.tasks.contains_key("GUNZIP_GFF"));
        assert!(pipeline.dependencies.tasks.contains_key("GFFREAD"));

        let gunzip_gtf = pipeline.dependencies.tasks.get("GUNZIP_GTF").unwrap();
        assert_eq!(
            gunzip_gtf.rules,
            Some(vec![RuleRequirement {
                name: "gunzip_gtf".into(),
                weight: 1.0,
                count: 1
            }])
        );

        let gunzip_gff = pipeline.dependencies.tasks.get("GUNZIP_GFF").unwrap();
        assert_eq!(
            gunzip_gff.rules,
            Some(vec![RuleRequirement {
                name: "gunzip_gff".into(),
                weight: 1.0,
                count: 1
            }])
        );

        let gffread = pipeline.dependencies.tasks.get("GFFREAD").unwrap();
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
    fn test_pipeline_subworkflows() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        assert!(!pipelines.is_empty());
        let pipeline = &pipelines[0];

        assert!(pipeline.dependencies.subworkflows.contains_key("PREPARE_GENOME"));
    }

    #[test]
    fn test_pipeline_steps() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        assert!(!pipelines.is_empty());
        let pipeline = &pipelines[0];

        assert!(pipeline.steps.is_some());
        assert!(pipeline.optional_steps.is_some());
    }

    #[test]
    fn test_pipeline_dependencies_structure() {
        let pipelines = load_pipelines_from_yamls(PIPELINE_YAML_PATH);
        assert!(!pipelines.is_empty());
        let pipeline = &pipelines[0];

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
        assert_eq!(pipelines.len(), 1);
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
    }

    #[rstest]
    fn test_register_single_process_no_match(mut pipeline_manager: TargetPipelineManager) {
        let process = create_process_trigger("some_process", 1000, 1);
        let result = pipeline_manager.register_process(&process, 1, None);
        assert_eq!(result, None);
    }

    #[rstest]
    fn test_register_gunzip_gtf_process(
        mut pipeline_manager: TargetPipelineManager,
        test_targets: Vec<Target>,
    ) {
        // Register a gunzip process that matches the gunzip_gtf rule
        let process = create_process_trigger("gzip -cd foo.gtf.gz", 1001, 1);
        let target = find_target_by_display_name(&test_targets, "gunzip_gtf").unwrap();
        let result = pipeline_manager.register_process(
            &process,
            1,
            Some(&target.display_name().to_string()),
        );

        assert_eq!(
            result,
            Some(TaskMatch {
                id: "GUNZIP_GTF".to_string(),
                description: Some("Unzip the GTF file.".to_string()),
                pid: 1,
                child_pids: vec![1001],
                score: 1.0,
                matched_weight: 1.0,
            })
        );
    }

    #[rstest]
    fn test_register_all_processes_for_star_preparegenome(
        mut pipeline_manager: TargetPipelineManager,
        test_targets: Vec<Target>,
    ) {
        let star_process = create_process_trigger("STAR --genomeDir foo", 2001, 2);
        let target = find_target_by_display_name(&test_targets, "star_preparegenome").unwrap();

        let result = pipeline_manager.register_process(
            &star_process,
            2,
            Some(&target.display_name().to_string()),
        );

        assert_eq!(
            result,
            Some(TaskMatch {
                id: "STAR_GENOMEGENERATE".to_string(),
                description: Some("Generate the STAR genome index.".to_string()),
                pid: 2,
                child_pids: vec![2001],
                score: 1.0,
                matched_weight: 1.0,
            })
        );
    }

    #[rstest]
    fn test_register_all_processes_for_bbmap_bbsplit(
        mut pipeline_manager: TargetPipelineManager,
        test_targets: Vec<Target>,
    ) {
        let bbmap_process = create_process_trigger("bbsplit.sh in=foo out=bar", 3001, 3);
        let target = find_target_by_display_name(&test_targets, "bbmap_bbsplit").unwrap();

        let result = pipeline_manager.register_process(
            &bbmap_process,
            3,
            Some(&target.display_name().to_string()),
        );

        assert_eq!(
            result,
            Some(TaskMatch {
                id: "BBMAP_BBSPLIT".to_string(),
                description: Some("Split reads by reference using BBMap.".to_string()),
                pid: 3,
                child_pids: vec![3001],
                score: 1.0,
                matched_weight: 1.0,
            })
        );
    }

    #[rstest]
    fn test_multiple_task_matches(
        mut pipeline_manager: TargetPipelineManager,
        test_targets: Vec<Target>,
    ) {
        // First match task 1
        let process1 = create_process_trigger("gzip -cd foo.gtf.gz", 4001, 4);
        let t1 = find_target_by_display_name(&test_targets, "gunzip_gtf").unwrap();
        let r1 = pipeline_manager.register_process(&process1, 4, Some(&t1.display_name().to_string()));
        assert!(r1.is_some());

        // Then match task 2
        let process2 = create_process_trigger("gffread foo.gff", 4002, 5);
        let t2 = find_target_by_display_name(&test_targets, "gffread").unwrap();
        let r2 = pipeline_manager.register_process(&process2, 5, Some(&t2.display_name().to_string()));
        assert!(r2.is_some());
    }

    #[rstest]
    fn test_duplicate_pid_registration(
        mut pipeline_manager: TargetPipelineManager,
        test_targets: Vec<Target>,
    ) {
        let process = create_process_trigger("gzip -cd foo.gtf.gz", 5001, 5);
        let t = find_target_by_display_name(&test_targets, "gunzip_gtf").unwrap();

        let r1 = pipeline_manager.register_process(&process, 5, Some(&t.display_name().to_string()));
        assert!(r1.is_some());

        // Duplicate identity (same pid -> same deterministic started_at) should be ignored
        let r2 = pipeline_manager.register_process(&process, 5, Some(&t.display_name().to_string()));
        assert_eq!(r2, None);
    }

    #[rstest]
    fn test_different_task_pids(mut pipeline_manager: TargetPipelineManager, test_targets: Vec<Target>) {
        let p1 = create_process_trigger("gzip -cd foo.gtf.gz", 6001, 6);
        let p2 = create_process_trigger("gzip -cd foo.gtf.gz", 6002, 7);
        let t = find_target_by_display_name(&test_targets, "gunzip_gtf").unwrap();

        let r1 = pipeline_manager.register_process(&p1, 6, Some(&t.display_name().to_string()));
        let r2 = pipeline_manager.register_process(&p2, 7, Some(&t.display_name().to_string()));

        assert!(r1.is_some());
        assert!(r2.is_some());
        assert_ne!(r1.unwrap().pid, r2.unwrap().pid);
    }

    // ------------------------------------------------------------
    // New semantic tests from the refactor (kept additive)
    // ------------------------------------------------------------

    // Helper to create a task with specific rules
    fn create_test_task(
        id: &str,
        rules: Vec<RuleRequirement>,
        optional_rules: Vec<RuleRequirement>,
    ) -> Task {
        Task {
            id: id.to_string(),
            description: Some("Test Task".to_string()),
            rules: if rules.is_empty() { None } else { Some(rules) },
            optional_rules: if optional_rules.is_empty() {
                None
            } else {
                Some(optional_rules)
            },
            specialized_rules: None,
            optional_specialized_rules: None,
        }
    }

    // Helper to create a rule requirement
    fn create_rule_requirement(name: &str, weight: f64, count: usize) -> RuleRequirement {
        RuleRequirement {
            name: name.to_string(),
            weight,
            count,
        }
    }

    #[test]
    fn test_pid_reuse() {
        // Setup manager
        let mut manager = TargetPipelineManager {
            _pipelines: vec![],
            tasks: Tasks::default(),
            candidate_matches: HashMap::new(),
            best_match: HashMap::new(),
            pid_to_process: HashMap::new(),
        };

        // Add a simple task
        let task = create_test_task(
            "TEST_TASK",
            vec![create_rule_requirement("test_rule", 1.0, 1)],
            vec![],
        );
        manager.tasks.tasks.insert("TEST_TASK".to_string(), task);

        // First process instance (pid=100, started_at=t0)
        let process1 = ProcessStartTrigger {
            pid: 100,
            ppid: 1,
            comm: "test".to_string(),
            argv: vec!["test".to_string()],
            command_string: "test".to_string(),
            started_at: Utc.timestamp_opt(1000, 0).unwrap(),
        };
        let res1 = manager.register_process(&process1, 1, Some(&"test_rule".to_string()));
        assert!(res1.is_some());

        // PID reused (pid=100) but started_at differs => should NOT be treated as duplicate
        let process2 = ProcessStartTrigger {
            pid: 100,
            ppid: 1,
            comm: "test".to_string(),
            argv: vec!["test".to_string()],
            command_string: "test".to_string(),
            started_at: Utc.timestamp_opt(2000, 0).unwrap(),
        };
        let res2 = manager.register_process(&process2, 1, Some(&"test_rule".to_string()));
        // This may or may not immediately produce a new match (depends on task composition),
        // but it must not be rejected as a duplicate identity.
        // The second process has a different started_at, so it should be accepted (not duplicate)
        let id2 = ProcessIdentity::from_process(&process2);
        assert!(manager.pid_to_process.contains_key(&id2));
    }

    #[test]
    fn test_cardinality() {
        let mut manager = TargetPipelineManager {
            _pipelines: vec![],
            tasks: Tasks::default(),
            candidate_matches: HashMap::new(),
            best_match: HashMap::new(),
            pid_to_process: HashMap::new(),
        };

        // Need 2 occurrences
        let task = create_test_task(
            "CARD_TASK",
            vec![create_rule_requirement("rule", 1.0, 2)],
            vec![],
        );
        manager.tasks.tasks.insert("CARD_TASK".to_string(), task);

        let p1 = ProcessStartTrigger {
            pid: 1,
            ppid: 10,
            comm: "r".to_string(),
            argv: vec!["r".to_string()],
            command_string: "r".to_string(),
            started_at: Utc.timestamp_opt(1, 0).unwrap(),
        };
        let r1 = manager.register_process(&p1, 10, Some(&"rule".to_string()));
        assert!(r1.is_none());

        let p2 = ProcessStartTrigger {
            pid: 2,
            ppid: 10,
            comm: "r".to_string(),
            argv: vec!["r".to_string()],
            command_string: "r".to_string(),
            started_at: Utc.timestamp_opt(2, 0).unwrap(),
        };
        let r2 = manager.register_process(&p2, 10, Some(&"rule".to_string()));
        assert!(r2.is_some());
        let m = r2.unwrap();
        assert_eq!(m.score, 1.0);
        assert_eq!(m.matched_weight, 1.0);
    }

    #[test]
    fn test_weighted_anchor() {
        let mut manager = TargetPipelineManager {
            _pipelines: vec![],
            tasks: Tasks::default(),
            candidate_matches: HashMap::new(),
            best_match: HashMap::new(),
            pid_to_process: HashMap::new(),
        };

        // Weight 10 required + weight 1 required, match only 10 => score 10/11 ≈ 0.91 (> 0.9)
        let task = create_test_task(
            "WEIGHT_TASK",
            vec![
                create_rule_requirement("anchor", 10.0, 1),
                create_rule_requirement("other", 1.0, 1),
            ],
            vec![],
        );
        manager.tasks.tasks.insert("WEIGHT_TASK".to_string(), task);

        let p = ProcessStartTrigger {
            pid: 1,
            ppid: 1,
            comm: "a".to_string(),
            argv: vec!["a".to_string()],
            command_string: "a".to_string(),
            started_at: Utc.timestamp_opt(1, 0).unwrap(),
        };
        let r = manager.register_process(&p, 1, Some(&"anchor".to_string()));
        // score = 10/11 ≈ 0.909 which is >= 0.9, so it should match
        assert!(r.is_some());
    }

    #[test]
    fn test_optional_subworkflow_task_categorization() {
        use crate::process_identification::target_pipeline::parser::pipeline::{
            Dependencies, Pipeline, Step, Subworkflow,
        };

        // Build a pipeline where:
        // - required step: subworkflow SUB_REQ containing task TASK_A
        // - optional step: optional_subworkflow SUB_OPT containing task TASK_B
        // - TASK_C appears in both SUB_REQ and SUB_OPT (should be required)
        let task_a = create_test_task("TASK_A", vec![create_rule_requirement("rule_a", 1.0, 1)], vec![]);
        let task_b = create_test_task("TASK_B", vec![create_rule_requirement("rule_b", 1.0, 1)], vec![]);
        let task_c = create_test_task("TASK_C", vec![create_rule_requirement("rule_c", 1.0, 1)], vec![]);

        let sub_req = Subworkflow {
            id: "SUB_REQ".to_string(),
            description: None,
            steps: Some(vec![Step::Task("TASK_A".to_string()), Step::Task("TASK_C".to_string())]),
            optional_steps: None,
        };
        let sub_opt = Subworkflow {
            id: "SUB_OPT".to_string(),
            description: None,
            steps: Some(vec![Step::Task("TASK_B".to_string()), Step::Task("TASK_C".to_string())]),
            optional_steps: None,
        };

        let deps = Dependencies::new(
            Some(vec![sub_req, sub_opt]),
            Some(vec![task_a, task_b, task_c]),
            None,
        );

        let steps = vec![Step::Subworkflow("SUB_REQ".to_string())];
        let optional_steps = vec![Step::OptionalSubworkflow("SUB_OPT".to_string())];

        let mut tasks = Tasks::default();
        tasks.add_steps(&steps, &deps, false).unwrap();
        tasks.add_steps(&optional_steps, &deps, true).unwrap();

        // TASK_A: reached through required subworkflow → required
        assert!(tasks.tasks.contains_key("TASK_A"), "TASK_A should be in required tasks");
        assert!(!tasks.optional_tasks.contains_key("TASK_A"), "TASK_A should NOT be in optional tasks");

        // TASK_B: reached only through optional subworkflow → optional
        assert!(!tasks.tasks.contains_key("TASK_B"), "TASK_B should NOT be in required tasks");
        assert!(tasks.optional_tasks.contains_key("TASK_B"), "TASK_B should be in optional tasks");

        // TASK_C: reached through both required AND optional → required (required overrides)
        assert!(tasks.tasks.contains_key("TASK_C"), "TASK_C should be in required tasks");
        assert!(!tasks.optional_tasks.contains_key("TASK_C"), "TASK_C should NOT be in optional tasks");
    }

    #[test]
    fn test_ambiguity_tiebreaker() {
        let mut manager = TargetPipelineManager {
            _pipelines: vec![],
            tasks: Tasks::default(),
            candidate_matches: HashMap::new(),
            best_match: HashMap::new(),
            pid_to_process: HashMap::new(),
        };

        // Task A: Score 1.0, Matched 10.0, Capacity 10.0, ID "A_TASK"
        let task_a = create_test_task(
            "A_TASK",
            vec![create_rule_requirement("rule", 10.0, 1)],
            vec![],
        );
        // Task B: Score 1.0, Matched 10.0, Capacity 10.0, ID "B_TASK"
        let task_b = create_test_task(
            "B_TASK",
            vec![create_rule_requirement("rule", 10.0, 1)],
            vec![],
        );

        manager.tasks.tasks.insert("A_TASK".to_string(), task_a);
        manager.tasks.tasks.insert("B_TASK".to_string(), task_b);

        let p = ProcessStartTrigger {
            pid: 1,
            ppid: 1,
            comm: "x".to_string(),
            argv: vec!["x".to_string()],
            command_string: "x".to_string(),
            started_at: Utc.timestamp_opt(1, 0).unwrap(),
        };

        let r = manager.register_process(&p, 1, Some(&"rule".to_string()));
        assert!(r.is_some());
        let m = r.unwrap();
        // Tie-breaker prefers lexicographically smallest id if everything else equal
        assert_eq!(m.id, "A_TASK");
    }
}
