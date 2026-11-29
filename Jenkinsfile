pipeline {
    agent any
    stages {
        stage('Setup & Unit Tests') {
            steps {
                bat 'python -m pip install -e ".[dev]"'
                bat 'pytest -v tests/'
                bat 'python scripts/code_hygiene_check.py analyzer'
            }
        }
        stage('13-Field Automated Test Framework') {
            steps {
                bat 'python scripts/test_framework_runner.py --mode offline --out reports\\jenkins_tfw'
            }
        }
        stage('TIRtcp Build Security Quality Gate') {
            steps {
                bat 'python -m analyzer.tirtcp --target test_scenarios\\pe_samples --mode offline --engagement-id "JENKINS-%BUILD_NUMBER%" --output reports\\jenkins_gate --fail-on critical'
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true
        }
    }
}
