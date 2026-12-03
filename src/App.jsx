import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Shield, ShieldAlert, ShieldCheck, Lock, Unlock, Server, Database, Key,
  Activity, AlertTriangle, CheckCircle2, XCircle, RefreshCw, Play, RotateCcw,
  FileText, Download, Search, Filter, ChevronRight, Terminal, Cpu, Eye,
  LogOut, LogIn, UserPlus, Sparkles, Clock, ArrowRight, Check, Info,
  Layers, Globe, Bell, Sliders, Code, ExternalLink, AlertOctagon, Menu, X
} from 'lucide-react';

// ============================================================================
// INITIAL SIMULATED AWS SECURITY DATA (Clearly labeled Demo Sandbox Data)
// ============================================================================
const INITIAL_FINDINGS = [
  {
    id: 'FND-2026-001',
    service: 'S3',
    resourceId: 'arn:aws:s3:::prod-customer-kyc-documents',
    resourceName: 'prod-customer-kyc-documents',
    region: 'us-east-1',
    title: 'Public Read/Write ACL & Missing Bucket Policy Block',
    severity: 'Critical',
    cvss: 9.8,
    status: 'Open',
    detectedAt: '2 mins ago',
    compliance: ['CIS AWS 2.1.5', 'SOC2 CC6.1', 'PCI-DSS 3.4'],
    aiSummary:
      'Bucket allows AllUsers READ and WRITE via legacy ACLs while BlockPublicAcls is disabled. Attackers can enumerate and exfiltrate sensitive KYC documents or upload malicious payloads.',
    attackVector:
      'Unauthenticated HTTP GET/PUT requests against s3.amazonaws.com/prod-customer-kyc-documents succeed without IAM credentials.',
    remediationTitle: 'Enable S3 Block Public Access & Enforce Private ACL',
    requiresApproval: true,
    beforeConfig: `{
  "Bucket": "prod-customer-kyc-documents",
  "PublicAccessBlockConfiguration": {
    "BlockPublicAcls": false,
    "IgnorePublicAcls": false,
    "BlockPublicPolicy": false,
    "RestrictPublicBuckets": false
  },
  "ACL": "public-read-write",
  "ServerSideEncryption": "None"
}`,
    afterConfig: `{
  "Bucket": "prod-customer-kyc-documents",
  "PublicAccessBlockConfiguration": {
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
  },
  "ACL": "private",
  "ServerSideEncryption": "AES256"
}`,
    boto3Snippet: `s3.put_public_access_block(
    Bucket='prod-customer-kyc-documents',
    PublicAccessBlockConfiguration={
        'BlockPublicAcls': True,
        'IgnorePublicAcls': True,
        'BlockPublicPolicy': True,
        'RestrictPublicBuckets': True
    }
)`
  },
  {
    id: 'FND-2026-002',
    service: 'IAM',
    resourceId: 'arn:aws:iam::482910492811:role/ci-deploy-runner-role',
    resourceName: 'ci-deploy-runner-role',
    region: 'global',
    title: 'Overly Permissive Wildcard Policy (AdministratorAccess)',
    severity: 'Critical',
    cvss: 9.6,
    status: 'Open',
    detectedAt: '11 mins ago',
    compliance: ['CIS AWS 1.16', 'NIST AC-6'],
    aiSummary:
      'CI/CD runner role attaches AdministratorAccess (*:*) across all AWS services, despite CloudTrail showing usage limited strictly to S3 PutObject and ECS UpdateService over 90 days.',
    attackVector:
      'Any compromised build pipeline step can escalate privileges to create root-equivalent IAM users or disable CloudTrail logging.',
    remediationTitle: 'Replace Wildcard Policy with CloudTrail-Derived Least-Privilege Policy',
    requiresApproval: true,
    beforeConfig: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}`,
    afterConfig: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "ecs:UpdateService"],
      "Resource": [
        "arn:aws:s3:::prod-app-artifacts/*",
        "arn:aws:ecs:us-east-1:482910492811:service/prod-cluster/*"
      ]
    }
  ]
}`,
    boto3Snippet: `iam.detach_role_policy(
    RoleName='ci-deploy-runner-role',
    PolicyArn='arn:aws:iam::aws:policy/AdministratorAccess'
)
iam.put_role_policy(
    RoleName='ci-deploy-runner-role',
    PolicyName='LeastPrivilegeDeployPolicy',
    PolicyDocument=json.dumps(scoped_policy)
)`
  },
  {
    id: 'FND-2026-003',
    service: 'EC2',
    resourceId: 'arn:aws:ec2:us-east-1:482910492811:security-group/sg-09f8a71b2c3d4e5f6',
    resourceName: 'sg-prod-bastion-ssh (0.0.0.0/0)',
    region: 'us-east-1',
    title: 'Unrestricted SSH (Port 22) & RDP (Port 3389) Exposed to 0.0.0.0/0',
    severity: 'High',
    cvss: 8.4,
    status: 'Open',
    detectedAt: '24 mins ago',
    compliance: ['CIS AWS 5.2', 'CIS AWS 5.3'],
    aiSummary:
      'Security group allows inbound TCP/22 from the entire public internet (0.0.0.0/0), exposing 4 production Linux instances to automated credential brute-force and zero-day SSH exploits.',
    attackVector:
      'External bots continuously scan 0.0.0.0/0 on port 22; 1,420 failed auth attempts detected in VPC Flow Logs over the last hour.',
    remediationTitle: 'Revoke 0.0.0.0/0 Ingress & Restrict to Corporate VPN CIDR (10.24.0.0/16)',
    requiresApproval: false,
    beforeConfig: `{
  "GroupId": "sg-09f8a71b2c3d4e5f6",
  "IpPermissions": [
    {
      "IpProtocol": "tcp",
      "FromPort": 22,
      "ToPort": 22,
      "IpRanges": [{ "CidrIp": "0.0.0.0/0", "Description": "Temp debug" }]
    }
  ]
}`,
    afterConfig: `{
  "GroupId": "sg-09f8a71b2c3d4e5f6",
  "IpPermissions": [
    {
      "IpProtocol": "tcp",
      "FromPort": 22,
      "ToPort": 22,
      "IpRanges": [{ "CidrIp": "10.24.0.0/16", "Description": "Corporate VPN Bastion" }]
    }
  ]
}`,
    boto3Snippet: `ec2.revoke_security_group_ingress(
    GroupId='sg-09f8a71b2c3d4e5f6',
    IpProtocol='tcp', FromPort=22, ToPort=22, CidrIp='0.0.0.0/0'
)
ec2.authorize_security_group_ingress(
    GroupId='sg-09f8a71b2c3d4e5f6',
    IpProtocol='tcp', FromPort=22, ToPort=22, CidrIp='10.24.0.0/16'
)`
  },
  {
    id: 'FND-2026-004',
    service: 'IAM',
    resourceId: 'arn:aws:iam::482910492811:user/legacy-vendor-sync',
    resourceName: 'legacy-vendor-sync (AKIA...9X2Q)',
    region: 'global',
    title: 'Stale Access Key Active 214 Days Without Rotation + No MFA',
    severity: 'High',
    cvss: 7.9,
    status: 'Open',
    detectedAt: '45 mins ago',
    compliance: ['CIS AWS 1.12', 'CIS AWS 1.14'],
    aiSummary:
      'Long-lived IAM user access key AKIAIOSFODNN7EXAMPLE9X2Q has not been rotated in 214 days and shows anomalous API calls from an unrecognized ASN.',
    attackVector:
      'Leaked static credentials in vendor repositories remain valid indefinitely until explicitly deactivated.',
    remediationTitle: 'Deactivate Stale Access Key & Enforce MFA Condition',
    requiresApproval: true,
    beforeConfig: `{
  "UserName": "legacy-vendor-sync",
  "AccessKeyId": "AKIAIOSFODNN7EXAMPLE9X2Q",
  "Status": "Active",
  "KeyAgeDays": 214,
  "MFADevices": []
}`,
    afterConfig: `{
  "UserName": "legacy-vendor-sync",
  "AccessKeyId": "AKIAIOSFODNN7EXAMPLE9X2Q",
  "Status": "Inactive",
  "KeyAgeDays": 214,
  "EnforceMFA": true
}`,
    boto3Snippet: `iam.update_access_key(
    UserName='legacy-vendor-sync',
    AccessKeyId='AKIAIOSFODNN7EXAMPLE9X2Q',
    Status='Inactive'
)`
  },
  {
    id: 'FND-2026-005',
    service: 'S3',
    resourceId: 'arn:aws:s3:::analytics-clickstream-lake-raw',
    resourceName: 'analytics-clickstream-lake-raw',
    region: 'us-west-2',
    title: 'Default Server-Side Encryption (SSE-KMS) Disabled & No TLS Policy',
    severity: 'Medium',
    cvss: 6.1,
    status: 'Open',
    detectedAt: '1 hr ago',
    compliance: ['CIS AWS 2.1.1', 'CIS AWS 2.1.2'],
    aiSummary:
      'Bucket lacks default KMS encryption and allows unencrypted HTTP transport (aws:SecureTransport=false), risking man-in-the-middle interception.',
    attackVector:
      'Clients connecting over plain HTTP transmit session metadata in cleartext.',
    remediationTitle: 'Enable SSE-KMS Encryption & Deny Non-HTTPS Requests',
    requiresApproval: false,
    beforeConfig: `{
  "Bucket": "analytics-clickstream-lake-raw",
  "Encryption": null,
  "SecureTransportOnly": false
}`,
    afterConfig: `{
  "Bucket": "analytics-clickstream-lake-raw",
  "Encryption": "aws:kms (alias/aws-s3-guardian-key)",
  "SecureTransportOnly": true
}`,
    boto3Snippet: `s3.put_bucket_encryption(
    Bucket='analytics-clickstream-lake-raw',
    ServerSideEncryptionConfiguration={
        'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms'}}]
    }
)`
  },
  {
    id: 'FND-2026-006',
    service: 'EC2',
    resourceId: 'arn:aws:ec2:us-east-1:482910492811:instance/i-0a1b2c3d4e5f67890',
    resourceName: 'i-0a1b2c3d4e5f67890 (api-gateway-worker)',
    region: 'us-east-1',
    title: 'IMDSv1 Enabled (Vulnerable to SSRF Credential Theft)',
    severity: 'Medium',
    cvss: 5.8,
    status: 'Open',
    detectedAt: '2 hrs ago',
    compliance: ['AWS Foundational Security EC2.8'],
    aiSummary:
      'Instance Metadata Service v1 (IMDSv1) is optional rather than requiring session-oriented IMDSv2 tokens, enabling SSRF vulnerabilities to steal IAM instance profile credentials.',
    attackVector:
      'An SSRF flaw in the web tier can query http://169.254.169.254/latest/meta-data/iam/security-credentials/ without a PUT token.',
    remediationTitle: 'Enforce IMDSv2 (HttpTokens = required)',
    requiresApproval: false,
    beforeConfig: `{
  "InstanceId": "i-0a1b2c3d4e5f67890",
  "MetadataOptions": {
    "HttpTokens": "optional",
    "HttpEndpoint": "enabled"
  }
}`,
    afterConfig: `{
  "InstanceId": "i-0a1b2c3d4e5f67890",
  "MetadataOptions": {
    "HttpTokens": "required",
    "HttpPutResponseHopLimit": 1,
    "HttpEndpoint": "enabled"
  }
}`,
    boto3Snippet: `ec2.modify_instance_metadata_options(
    InstanceId='i-0a1b2c3d4e5f67890',
    HttpTokens='required',
    HttpPutResponseHopLimit=1
)`
  },
  {
    id: 'FND-2026-007',
    service: 'S3',
    resourceId: 'arn:aws:s3:::guardian-cloudtrail-archive-logs',
    resourceName: 'guardian-cloudtrail-archive-logs',
    region: 'us-east-1',
    title: 'S3 Server Access Logging Not Enabled on Audit Bucket',
    severity: 'Low',
    cvss: 3.4,
    status: 'Remediated',
    detectedAt: '4 hrs ago',
    compliance: ['CIS AWS 3.6'],
    aiSummary:
      'Audit trail bucket lacked object-level server access logging. Automatically remediated by routing access logs to centralized security logging bucket.',
    attackVector:
      'Forensic investigation blind spot if bucket policies or lifecycle rules are modified.',
    remediationTitle: 'Enable S3 Server Access Logging to Central Security Bucket',
    requiresApproval: false,
    beforeConfig: `{
  "Bucket": "guardian-cloudtrail-archive-logs",
  "LoggingEnabled": null
}`,
    afterConfig: `{
  "Bucket": "guardian-cloudtrail-archive-logs",
  "LoggingEnabled": {
    "TargetBucket": "guardian-central-access-logs",
    "TargetPrefix": "cloudtrail-bucket/"
  }
}`,
    boto3Snippet: `s3.put_bucket_logging(
    Bucket='guardian-cloudtrail-archive-logs',
    BucketLoggingStatus={'LoggingEnabled': {'TargetBucket': 'guardian-central-access-logs', 'TargetPrefix': 'cloudtrail-bucket/'}}
)`
  }
];

const INITIAL_AUDIT_LOGS = [
  {
    id: 'LOG-9041',
    timestamp: '2026-12-03 18:42:10 UTC',
    actor: 'Guardian-AI-AutoBot (STS Role)',
    action: 'PutBucketLogging',
    target: 'guardian-cloudtrail-archive-logs',
    status: 'Success',
    rollbackAvailable: true,
    findingId: 'FND-2026-007'
  },
  {
    id: 'LOG-9040',
    timestamp: '2026-12-03 18:30:04 UTC',
    actor: 'CloudWatch EventBridge Trigger',
    action: 'RunContinuousSecurityScan',
    target: 'Account 4829-1049-2811 (us-east-1, us-west-2)',
    status: 'Success',
    rollbackAvailable: false,
    findingId: null
  },
  {
    id: 'LOG-9039',
    timestamp: '2026-12-03 17:15:48 UTC',
    actor: 'AI Risk Engine v4.2',
    action: 'ClassifyVulnerabilitySeverity',
    target: 'prod-customer-kyc-documents (CVSS 9.8)',
    status: 'Alert Sent (SNS)',
    rollbackAvailable: false,
    findingId: 'FND-2026-001'
  }
];

const FASTAPI_BACKEND_CODE = `# backend/main.py — Production FastAPI + Boto3 Security Guardian Engine
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import boto3
from botocore.exceptions import ClientError
import os

app = FastAPI(title="AI-Powered AWS Cloud Security Guardian API", version="2.4.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_assumed_aws_session(role_arn: str, external_id: str):
    """Assume least-privilege cross-account IAM role via AWS STS (Zero static keys)."""
    sts = boto3.client("sts")
    creds = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="GuardianSecurityAuditSession",
        ExternalId=external_id,
        DurationSeconds=900
    )["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

@app.get("/api/v1/scan/s3")
def scan_s3_buckets(role_arn: str, external_id: str):
    session = get_assumed_aws_session(role_arn, external_id)
    s3 = session.client("s3")
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(pab.values()):
                findings.append({"bucket": name, "issue": "PublicAccessBlockIncomplete", "severity": "Critical"})
        except ClientError:
            findings.append({"bucket": name, "issue": "NoPublicAccessBlockConfigured", "severity": "Critical"})
    return {"scanned": True, "findings": findings}

@app.post("/api/v1/remediate/s3/{bucket_name}")
def remediate_s3_public_access(bucket_name: str, role_arn: str, external_id: str):
    session = get_assumed_aws_session(role_arn, external_id)
    s3 = session.client("s3")
    # Capture snapshot before remediation for rollback support
    snapshot = s3.get_bucket_acl(Bucket=bucket_name)
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return {"status": "Remediated", "bucket": bucket_name, "rollback_snapshot_saved": True}
`;

// ============================================================================
// HELPER COMPONENTS
// ============================================================================
const SeverityBadge = ({ severity }) => {
  const styles = {
    Critical: 'bg-rose-500/15 text-rose-400 border-rose-500/40 shadow-[0_0_12px_rgba(244,63,94,0.18)]',
    High: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
    Medium: 'bg-sky-500/15 text-sky-400 border-sky-500/40',
    Low: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40'
  };
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles[severity] || styles.Low}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${
        severity === 'Critical' ? 'bg-rose-400 animate-ping' :
        severity === 'High' ? 'bg-amber-400' :
        severity === 'Medium' ? 'bg-sky-400' : 'bg-emerald-400'
      }`} />
      {severity}
    </span>
  );
};

const StatusBadge = ({ status }) => {
  if (status === 'Remediated') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
        <CheckCircle2 className="w-3.5 h-3.5" /> Remediated
      </span>
    );
  }
  if (status === 'Pending Approval') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md text-xs font-medium bg-purple-500/15 text-purple-300 border border-purple-500/30">
        <Clock className="w-3.5 h-3.5" /> Awaiting Approval
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md text-xs font-medium bg-rose-500/15 text-rose-300 border border-rose-500/30">
      <AlertTriangle className="w-3.5 h-3.5" /> Open Risk
    </span>
  );
};

// ============================================================================
// MAIN APPLICATION
// ============================================================================
export default function App() {
  // Navigation & Auth State
  const [view, setView] = useState('landing'); // 'landing' | 'dashboard'
  const [authModal, setAuthModal] = useState(null); // null | 'login' | 'register' | 'demo'
  const [user, setUser] = useState(null);
  const [authForm, setAuthForm] = useState({ name: '', email: '', password: '', accountId: '4829-1049-2811', region: 'us-east-1' });
  const [authError, setAuthError] = useState('');

  // Dashboard Navigation & Filters
  const [activeTab, setActiveTab] = useState('overview'); // 'overview' | 'findings' | 'ai-analyzer' | 'remediation' | 'audit' | 'blueprint'
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [serviceFilter, setServiceFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Core Security State
  const [findings, setFindings] = useState(INITIAL_FINDINGS);
  const [selectedFindingId, setSelectedFindingId] = useState(INITIAL_FINDINGS[0].id);
  const [auditLogs, setAuditLogs] = useState(INITIAL_AUDIT_LOGS);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [toast, setToast] = useState(null);
  const [autoRemediateLowMed, setAutoRemediateLowMed] = useState(false);

  // AI Copilot Interactive State
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiChatHistory, setAiChatHistory] = useState([
    {
      role: 'assistant',
      text: 'Guardian AI Security Copilot online. Select any AWS vulnerability or ask me to generate least-privilege IAM policies, CIS benchmark mappings, or incident response playbooks.'
    }
  ]);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Computed Metrics
  const stats = useMemo(() => {
    const totalResources = 148;
    const openFindings = findings.filter(f => f.status !== 'Remediated');
    const criticalOpen = openFindings.filter(f => f.severity === 'Critical').length;
    const highOpen = openFindings.filter(f => f.severity === 'High').length;
    const mediumOpen = openFindings.filter(f => f.severity === 'Medium').length;
    const lowOpen = openFindings.filter(f => f.severity === 'Low').length;
    const remediatedCount = findings.filter(f => f.status === 'Remediated').length;
    const pendingApprovals = findings.filter(f => f.status === 'Pending Approval').length;

    // Dynamic Security Score (0 - 100)
    const penalty = criticalOpen * 14 + highOpen * 8 + mediumOpen * 4 + lowOpen * 1;
    const score = Math.max(18, Math.min(100, 100 - penalty));

    return {
      totalResources,
      totalVulnerabilities: openFindings.length,
      criticalOpen,
      highOpen,
      mediumOpen,
      lowOpen,
      remediatedCount,
      pendingApprovals,
      score
    };
  }, [findings]);

  const filteredFindings = useMemo(() => {
    return findings.filter(f => {
      const matchesService = serviceFilter === 'ALL' || f.service === serviceFilter;
      const matchesSeverity = severityFilter === 'ALL' || f.severity === severityFilter;
      const matchesStatus = statusFilter === 'ALL' || f.status === statusFilter;
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        !q ||
        f.title.toLowerCase().includes(q) ||
        f.resourceName.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q) ||
        f.service.toLowerCase().includes(q);
      return matchesService && matchesSeverity && matchesStatus && matchesSearch;
    });
  }, [findings, serviceFilter, severityFilter, statusFilter, searchQuery]);

  const selectedFinding = useMemo(
    () => findings.find(f => f.id === selectedFindingId) || findings[0],
    [findings, selectedFindingId]
  );

  // Handlers
  const handleAuthSubmit = (e, mode) => {
    e.preventDefault();
    setAuthError('');
    if (mode === 'demo') {
      setUser({
        name: 'Cloud Security Architect (Guest)',
        email: 'demo@guardian-sec.io',
        role: 'Simulated AWS Sandbox',
        accountId: authForm.accountId || '4829-1049-2811',
        region: authForm.region || 'us-east-1',
        isDemo: true
      });
      setAuthModal(null);
      setView('dashboard');
      showToast('Connected to Simulated AWS Demo Sandbox (No live AWS credentials used)', 'info');
      return;
    }

    if (!authForm.email.includes('@') || authForm.password.length < 6) {
      setAuthError('Enter a valid work email and a password of at least 6 characters.');
      return;
    }

    setUser({
      name: mode === 'register' && authForm.name ? authForm.name : authForm.email.split('@')[0],
      email: authForm.email,
      role: 'AWS Security Admin (Sandbox)',
      accountId: authForm.accountId || '4829-1049-2811',
      region: authForm.region || 'us-east-1',
      isDemo: true
    });
    setAuthModal(null);
    setView('dashboard');
    showToast(`Authenticated as ${authForm.email}`);
  };

  const triggerContinuousScan = () => {
    if (isScanning) return;
    setIsScanning(true);
    setScanProgress(12);

    const steps = [35, 68, 92, 100];
    steps.forEach((pct, idx) => {
      setTimeout(() => {
        setScanProgress(pct);
        if (pct === 100) {
          setIsScanning(false);
          const now = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
          setAuditLogs(prev => [
            {
              id: `LOG-${Math.floor(9042 + Math.random() * 900)}`,
              timestamp: now,
              actor: user?.name || 'Security Admin',
              action: 'ManualAWSComplianceScan (S3, IAM, EC2)',
              target: `Account ${user?.accountId || '4829-1049-2811'}`,
              status: 'Success',
              rollbackAvailable: false,
              findingId: null
            },
            ...prev
          ]);
          showToast('AWS Multi-Service Scan completed across 148 resources.');
        }
      }, (idx + 1) * 450);
    });
  };

  const handleRemediate = (finding, bypassApproval = false) => {
    if (finding.requiresApproval && !bypassApproval && finding.status !== 'Pending Approval') {
      setFindings(prev =>
        prev.map(f => (f.id === finding.id ? { ...f, status: 'Pending Approval' } : f))
      );
      const now = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
      setAuditLogs(prev => [
        {
          id: `LOG-${Math.floor(9042 + Math.random() * 900)}`,
          timestamp: now,
          actor: user?.name || 'Security Admin',
          action: `QueuedForApproval: ${finding.remediationTitle}`,
          target: finding.resourceName,
          status: 'Awaiting Approval',
          rollbackAvailable: false,
          findingId: finding.id
        },
        ...prev
      ]);
      showToast(`High-impact change queued for Security Lead approval (${finding.id})`, 'info');
      return;
    }

    setFindings(prev =>
      prev.map(f => (f.id === finding.id ? { ...f, status: 'Remediated' } : f))
    );
    const now = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setAuditLogs(prev => [
      {
        id: `LOG-${Math.floor(9042 + Math.random() * 900)}`,
        timestamp: now,
        actor: `${user?.name || 'Admin'} via STS-RemediationLambda`,
        action: `Executed: ${finding.remediationTitle}`,
        target: finding.resourceName,
        status: 'Success (Snapshot Saved)',
        rollbackAvailable: true,
        findingId: finding.id
      },
      ...prev
    ]);
    showToast(`Remediated ${finding.resourceName} — Security Score updated!`);
  };

  const handleRollback = (findingId) => {
    const target = findings.find(f => f.id === findingId);
    if (!target) return;

    setFindings(prev =>
      prev.map(f => (f.id === findingId ? { ...f, status: 'Open' } : f))
    );
    const now = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setAuditLogs(prev => [
      {
        id: `LOG-${Math.floor(9042 + Math.random() * 900)}`,
        timestamp: now,
        actor: user?.name || 'Security Admin',
        action: `RollbackRestoredSnapshot: ${target.resourceName}`,
        target: target.resourceName,
        status: 'Rolled Back',
        rollbackAvailable: false,
        findingId: target.id
      },
      ...prev
    ]);
    showToast(`Configuration rolled back to pre-remediation snapshot for ${target.resourceName}`, 'info');
  };

  const handleAskAiCopilot = (e) => {
    e.preventDefault();
    if (!aiPrompt.trim()) return;
    const question = aiPrompt.trim();
    setAiPrompt('');

    const reply = `AI Analysis for "${question}" regarding **${selectedFinding.resourceName}** (${selectedFinding.service} • ${selectedFinding.severity}):\n• Root Cause: ${selectedFinding.aiSummary}\n• Recommended Action: ${selectedFinding.remediationTitle}.\n• Compliance Impact: Directly resolves ${selectedFinding.compliance.join(', ')} control violations with zero downtime when rolled out via staged STS execution.`;

    setAiChatHistory(prev => [
      ...prev,
      { role: 'user', text: question },
      { role: 'assistant', text: reply }
    ]);
  };

  const downloadExecutiveReport = (format = 'md') => {
    const timestamp = new Date().toISOString();
    let content = '';
    let mime = 'text/markdown';
    let filename = `aws-security-guardian-report-${timestamp.slice(0, 10)}.md`;

    if (format === 'json') {
      mime = 'application/json';
      filename = `aws-security-guardian-report-${timestamp.slice(0, 10)}.json`;
      content = JSON.stringify(
        {
          generatedAt: timestamp,
          environment: 'SIMULATED_DEMO_SANDBOX',
          awsAccountId: user?.accountId || '4829-1049-2811',
          securityScore: stats.score,
          metrics: stats,
          findings
        },
        null,
        2
      );
    } else {
      content = `# AI-Powered AWS Cloud Security Guardian — Executive Audit Report
- **Generated:** ${timestamp}
- **Environment Mode:** Simulated AWS Demo Sandbox (Account \`${user?.accountId || '4829-1049-2811'}\`)
- **Overall Security Posture Score:** **${stats.score} / 100**
- **Resources Monitored:** ${stats.totalResources} (S3, IAM, EC2)
- **Open Vulnerabilities:** ${stats.totalVulnerabilities} (Critical: ${stats.criticalOpen}, High: ${stats.highOpen}, Medium: ${stats.mediumOpen}, Low: ${stats.lowOpen})
- **Remediated Issues:** ${stats.remediatedCount}

---

## Detailed Findings & AI Risk Analysis

${findings
  .map(
    f => `### [${f.severity.toUpperCase()}] ${f.id}: ${f.title}
- **Service / Resource:** ${f.service} — \`${f.resourceId}\`
- **Status:** ${f.status}
- **CVSS Score:** ${f.cvss} | **Compliance:** ${f.compliance.join(', ')}
- **AI Risk Explanation:** ${f.aiSummary}
- **Recommended Fix:** ${f.remediationTitle}
`
  )
  .join('\n')}
`;
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${filename}`);
  };

  // ==========================================================================
  // VIEW 1: SAAS CYBERSECURITY LANDING PAGE
  // ==========================================================================
  if (view === 'landing') {
    return (
      <div className="min-h-screen bg-[#060913] text-slate-100 font-sans selection:bg-cyan-500/30 selection:text-cyan-200 overflow-x-hidden">
        {/* Background Cyber Grid & Glow */}
        <div className="fixed inset-0 pointer-events-none">
          <div className="absolute inset-0 bg-[linear-gradient(to_right,#0f172a_1px,transparent_1px),linear-gradient(to_bottom,#0f172a_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_80%_50%_at_50%_0%,#000_70%,transparent_110%)]" />
          <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[780px] h-[380px] bg-cyan-500/10 blur-[120px] rounded-full" />
        </div>

        {/* Navbar */}
        <header className="relative z-10 border-b border-slate-800/80 bg-[#060913]/80 backdrop-blur-md">
          <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-[0_0_20px_rgba(34,211,238,0.35)]">
                <Shield className="w-5 h-5 text-slate-950 stroke-[2.4]" />
              </div>
              <div>
                <span className="font-bold tracking-tight text-white text-lg">AWS Cloud Security Guardian</span>
                <span className="ml-2 text-[10px] uppercase tracking-widest px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                  AI-CSPM
                </span>
              </div>
            </div>

            <nav className="hidden md:flex items-center gap-8 text-sm text-slate-400">
              <a href="#capabilities" className="hover:text-cyan-400 transition">Capabilities</a>
              <a href="#architecture" className="hover:text-cyan-400 transition">Zero-Trust Architecture</a>
              <a href="#compliance" className="hover:text-cyan-400 transition">CIS & SOC2</a>
            </nav>

            <div className="flex items-center gap-3">
              <button
                onClick={() => setAuthModal('login')}
                className="px-3.5 py-1.5 text-sm font-medium text-slate-300 hover:text-white transition"
              >
                Sign In
              </button>
              <button
                onClick={() => setAuthModal('register')}
                className="px-4 py-1.5 text-sm font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-white border border-slate-700 transition"
              >
                Register
              </button>
              <button
                onClick={() => setAuthModal('demo')}
                className="px-4 py-1.5 text-sm font-semibold rounded-lg bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 hover:opacity-95 shadow-[0_0_20px_rgba(34,211,238,0.3)] transition flex items-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5 fill-current" /> Live Demo
              </button>
            </div>
          </div>
        </header>

        {/* Hero Section */}
        <main className="relative z-10 max-w-7xl mx-auto px-6 pt-16 pb-24">
          <div className="grid lg:grid-cols-12 gap-12 items-center">
            <div className="lg:col-span-7 space-y-6">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-xs font-medium">
                <Sparkles className="w-3.5 h-3.5" />
                Autonomous Cloud Security Posture Management & Self-Healing IAM
              </div>

              <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-white leading-[1.1]">
                Detect, Analyze &{' '}
                <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 via-sky-400 to-indigo-400">
                  Auto-Remediate
                </span>{' '}
                AWS Risks in Seconds.
              </h1>

              <p className="text-lg text-slate-400 max-w-2xl leading-relaxed">
                Continuous AI threat intelligence for <strong className="text-slate-200">Amazon S3</strong>,{' '}
                <strong className="text-slate-200">AWS IAM</strong>, and{' '}
                <strong className="text-slate-200">Amazon EC2</strong>. Eliminate public buckets, wildcard IAM policies, and exposed security groups with approval-gated automation and one-click snapshot rollback.
              </p>

              <div className="flex flex-wrap items-center gap-4 pt-2">
                <button
                  onClick={() => setAuthModal('demo')}
                  className="px-6 py-3.5 rounded-xl font-semibold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 hover:brightness-110 shadow-[0_0_30px_rgba(34,211,238,0.35)] transition flex items-center gap-2"
                >
                  Launch Interactive Sandbox <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  onClick={() => setAuthModal('register')}
                  className="px-6 py-3.5 rounded-xl font-semibold bg-slate-900/90 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition flex items-center gap-2"
                >
                  <UserPlus className="w-4 h-4 text-cyan-400" /> Create Admin Account
                </button>
              </div>

              <div className="grid grid-cols-3 gap-6 pt-6 border-t border-slate-800/80 max-w-xl">
                <div>
                  <div className="text-2xl font-bold text-white">&lt; 4.2s</div>
                  <div className="text-xs text-slate-400">Mean Drift Detection</div>
                </div>
                <div>
                  <div className="text-2xl font-bold text-cyan-400">Zero Keys</div>
                  <div className="text-xs text-slate-400">STS AssumeRole Auth</div>
                </div>
                <div>
                  <div className="text-2xl font-bold text-emerald-400">1-Click</div>
                  <div className="text-xs text-slate-400">Snapshot Rollback</div>
                </div>
              </div>
            </div>

            {/* Animated Security Radar Graphic */}
            <div className="lg:col-span-5">
              <div className="relative rounded-2xl bg-[#0B1120]/90 border border-slate-800 p-6 shadow-2xl backdrop-blur-xl">
                <div className="flex items-center justify-between mb-4">
                  <span className="text-xs font-mono text-cyan-400 flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
                    GUARDIAN_SENTINEL_ENGINE :: ACTIVE
                  </span>
                  <span className="text-xs font-mono text-slate-500">us-east-1</span>
                </div>

                {/* SVG Animated Radar */}
                <div className="relative flex items-center justify-center my-4">
                  <svg viewBox="0 0 260 260" className="w-64 h-64">
                    <defs>
                      <radialGradient id="radarGlow" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.25" />
                        <stop offset="100%" stopColor="#0f172a" stopOpacity="0" />
                      </radialGradient>
                    </defs>
                    <circle cx="130" cy="130" r="120" fill="url(#radarGlow)" />
                    <circle cx="130" cy="130" r="110" fill="none" stroke="#1e293b" strokeWidth="1.5" strokeDasharray="4 4" />
                    <circle cx="130" cy="130" r="78" fill="none" stroke="#1e293b" strokeWidth="1.5" />
                    <circle cx="130" cy="130" r="44" fill="none" stroke="#0e7490" strokeWidth="1.5" />
                    <line x1="130" y1="10" x2="130" y2="250" stroke="#1e293b" strokeWidth="1" />
                    <line x1="10" y1="130" x2="250" y2="130" stroke="#1e293b" strokeWidth="1" />

                    {/* Rotating Sweep */}
                    <g className="origin-center animate-[spin_6s_linear_infinite]">
                      <path d="M130,130 L130,20 A110,110 0 0,1 225,75 Z" fill="#22d3ee" fillOpacity="0.16" />
                      <line x1="130" y1="130" x2="130" y2="20" stroke="#22d3ee" strokeWidth="2" />
                    </g>

                    {/* Threat Nodes */}
                    <circle cx="178" cy="72" r="5" fill="#f43f5e" className="animate-pulse" />
                    <circle cx="82" cy="168" r="5" fill="#f59e0b" />
                    <circle cx="165" cy="175" r="5" fill="#10b981" />
                  </svg>

                  <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                    <div className="w-16 h-16 rounded-2xl bg-slate-950 border border-cyan-500/50 flex items-center justify-center shadow-[0_0_25px_rgba(34,211,238,0.4)]">
                      <ShieldCheck className="w-8 h-8 text-cyan-400" />
                    </div>
                  </div>
                </div>

                {/* Live Telemetry Feed Preview */}
                <div className="space-y-2 font-mono text-xs">
                  <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center justify-between">
                    <span className="text-rose-300">[CRITICAL] S3 Public ACL Detected</span>
                    <span className="text-rose-400">CVSS 9.8</span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-center justify-between">
                    <span className="text-amber-300">[HIGH] SG 0.0.0.0/0 Port 22 Open</span>
                    <span className="text-amber-400">Auto-Fix Ready</span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-between">
                    <span className="text-emerald-300">[FIXED] CloudTrail S3 Access Logs</span>
                    <span className="text-emerald-400">Verified</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Core Features Grid */}
          <section id="capabilities" className="mt-24 grid md:grid-cols-3 gap-6">
            {[
              {
                icon: Database,
                title: 'Amazon S3 Posture Guard',
                desc: 'Detects public ACLs, missing Block Public Access flags, unencrypted buckets, and non-HTTPS transport policies.'
              },
              {
                icon: Key,
                title: 'AWS IAM Least-Privilege AI',
                desc: 'Analyzes CloudTrail usage history to shrink wildcard (*:*) policies into scoped least-privilege JSON roles and flags stale keys.'
              },
              {
                icon: Server,
                title: 'Amazon EC2 Perimeter Defense',
                desc: 'Identifies 0.0.0.0/0 SSH/RDP ingress rules, exposed database ports, and IMDSv1 SSRF vulnerabilities.'
              }
            ].map((item, idx) => (
              <div key={idx} className="p-6 rounded-2xl bg-[#0B1120] border border-slate-800/90 hover:border-cyan-500/40 transition">
                <div className="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center mb-4">
                  <item.icon className="w-5 h-5 text-cyan-400" />
                </div>
                <h3 className="text-lg font-bold text-white mb-2">{item.title}</h3>
                <p className="text-sm text-slate-400 leading-relaxed">{item.desc}</p>
              </div>
            ))}
          </section>
        </main>

        {/* Auth / Demo Sandbox Modal */}
        {authModal && (
          <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
            <div className="w-full max-w-md rounded-2xl bg-[#0B1120] border border-slate-700 p-6 shadow-2xl">
              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-2.5">
                  <Shield className="w-5 h-5 text-cyan-400" />
                  <h2 className="text-lg font-bold text-white">
                    {authModal === 'demo'
                      ? 'Launch Simulated AWS Demo Sandbox'
                      : authModal === 'register'
                      ? 'Create Security Admin Account'
                      : 'Sign In to Guardian Console'}
                  </h2>
                </div>
                <button onClick={() => setAuthModal(null)} className="text-slate-400 hover:text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>

              {authModal === 'demo' && (
                <div className="mb-4 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 leading-relaxed">
                  <strong>Transparent Sandbox Notice:</strong> Demo mode uses realistic simulated telemetry for S3, IAM, and EC2 resources. No real AWS credentials are stored or transmitted.
                </div>
              )}

              <form onSubmit={(e) => handleAuthSubmit(e, authModal)} className="space-y-4">
                {authModal === 'register' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-400 mb-1">Full Name</label>
                    <input
                      type="text"
                      required
                      placeholder="Alex Mercer"
                      value={authForm.name}
                      onChange={e => setAuthForm({ ...authForm, name: e.target.value })}
                      className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:border-cyan-400 focus:outline-none"
                    />
                  </div>
                )}

                {authModal !== 'demo' && (
                  <>
                    <div>
                      <label className="block text-xs font-medium text-slate-400 mb-1">Work Email</label>
                      <input
                        type="email"
                        required
                        placeholder="secops@enterprise.io"
                        value={authForm.email}
                        onChange={e => setAuthForm({ ...authForm, email: e.target.value })}
                        className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:border-cyan-400 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-400 mb-1">Password</label>
                      <input
                        type="password"
                        required
                        placeholder="••••••••"
                        value={authForm.password}
                        onChange={e => setAuthForm({ ...authForm, password: e.target.value })}
                        className="w-full px-3.5 py-2.5 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:border-cyan-400 focus:outline-none"
                      />
                    </div>
                  </>
                )}

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-400 mb-1">Target AWS Account ID</label>
                    <input
                      type="text"
                      value={authForm.accountId}
                      onChange={e => setAuthForm({ ...authForm, accountId: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-cyan-300 focus:border-cyan-400 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-400 mb-1">Primary Region</label>
                    <select
                      value={authForm.region}
                      onChange={e => setAuthForm({ ...authForm, region: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs font-mono text-slate-200 focus:border-cyan-400 focus:outline-none"
                    >
                      <option value="us-east-1">us-east-1 (N. Virginia)</option>
                      <option value="us-west-2">us-west-2 (Oregon)</option>
                      <option value="eu-west-1">eu-west-1 (Ireland)</option>
                      <option value="ap-south-1">ap-south-1 (Mumbai)</option>
                    </select>
                  </div>
                </div>

                {authError && <p className="text-xs text-rose-400">{authError}</p>}

                <button
                  type="submit"
                  className="w-full py-2.5 rounded-lg font-semibold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 hover:brightness-110 transition"
                >
                  {authModal === 'demo' ? 'Enter Simulated AWS Dashboard' : authModal === 'register' ? 'Create Account & Launch' : 'Sign In'}
                </button>
              </form>
            </div>
          </div>
        )}
      </div>
    );
  }

  // ==========================================================================
  // VIEW 2: ENTERPRISE SECURITY DASHBOARD
  // ==========================================================================
  const navItems = [
    { id: 'overview', label: 'Security Overview', icon: Activity },
    { id: 'findings', label: 'S3 / IAM / EC2 Findings', icon: ShieldAlert, badge: stats.totalVulnerabilities },
    { id: 'ai-analyzer', label: 'AI Risk Analyzer', icon: Sparkles },
    { id: 'remediation', label: 'Auto-Remediation & Rollback', icon: Sliders, badge: stats.pendingApprovals || null },
    { id: 'audit', label: 'CloudTrail Audit & Reports', icon: FileText },
    { id: 'blueprint', label: 'FastAPI + STS Backend', icon: Code }
  ];

  return (
    <div className="min-h-screen bg-[#060913] text-slate-100 flex font-sans">
      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2.5 px-4 py-3 rounded-xl bg-slate-900 border border-cyan-500/40 shadow-2xl text-sm text-white">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{toast.message}</span>
        </div>
      )}

      {/* Sidebar */}
      <aside className={`fixed inset-y-0 left-0 z-40 w-68 bg-[#090E1C] border-r border-slate-800/90 flex flex-col transition-transform lg:static lg:translate-x-0 ${mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="h-16 px-5 border-b border-slate-800/80 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center">
              <Shield className="w-4 h-4 text-slate-950 stroke-[2.5]" />
            </div>
            <div>
              <div className="font-bold text-sm text-white leading-tight">AWS Guardian</div>
              <div className="text-[10px] font-mono text-cyan-400">CSPM + AI REMEDIATION</div>
            </div>
          </div>
          <button onClick={() => setMobileMenuOpen(false)} className="lg:hidden text-slate-400">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Sandbox Indicator */}
        <div className="mx-4 mt-4 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30">
          <div className="flex items-center justify-between text-[11px] font-semibold text-amber-300">
            <span>SIMULATED DEMO MODE</span>
            <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1">
            Acct: {user?.accountId || '4829-1049-2811'}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            Region: {user?.region || 'us-east-1'}
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1">
          {navItems.map(item => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                  {item.label}
                </span>
                {item.badge !== null && item.badge !== undefined && (
                  <span className={`px-2 py-0.5 text-[11px] rounded-full font-semibold ${
                    active ? 'bg-cyan-400 text-slate-950' : 'bg-slate-800 text-slate-300'
                  }`}>
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* User Footer */}
        <div className="p-4 border-t border-slate-800/80">
          <div className="flex items-center justify-between">
            <div className="truncate">
              <div className="text-xs font-semibold text-white truncate">{user?.name}</div>
              <div className="text-[11px] text-slate-400 truncate">{user?.email}</div>
            </div>
            <button
              onClick={() => setView('landing')}
              title="Exit to Landing Page"
              className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Header */}
        <header className="h-16 px-6 border-b border-slate-800/80 bg-[#090E1C]/80 backdrop-blur-md flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button onClick={() => setMobileMenuOpen(true)} className="lg:hidden text-slate-400 hover:text-white">
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-base sm:text-lg font-bold text-white">
              {navItems.find(n => n.id === activeTab)?.label}
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={triggerContinuousScan}
              disabled={isScanning}
              className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition flex items-center gap-2 disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isScanning ? 'animate-spin' : ''}`} />
              {isScanning ? `Scanning AWS (${scanProgress}%)...` : 'Run AWS Security Scan'}
            </button>
            <button
              onClick={() => downloadExecutiveReport('md')}
              className="hidden sm:flex px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition items-center gap-2"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" /> Export Report
            </button>
          </div>
        </header>

        {/* Scan Progress Bar */}
        {isScanning && (
          <div className="h-1 w-full bg-slate-900">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-blue-500 transition-all duration-300"
              style={{ width: `${scanProgress}%` }}
            />
          </div>
        )}

        {/* Workspace Body */}
        <main className="flex-1 p-6 max-w-7xl w-full mx-auto space-y-6">
          {/* ================================================================
              TAB 1: SECURITY OVERVIEW
             ================================================================ */}
          {activeTab === 'overview' && (
            <>
              {/* KPI Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                <div className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800">
                  <div className="text-xs text-slate-400 flex items-center justify-between">
                    <span>AWS Resources Monitored</span>
                    <Layers className="w-4 h-4 text-cyan-400" />
                  </div>
                  <div className="text-2xl font-bold text-white mt-2">{stats.totalResources}</div>
                  <div className="text-[11px] text-slate-500 mt-1">42 S3 • 68 IAM • 38 EC2</div>
                </div>

                <div className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800">
                  <div className="text-xs text-slate-400 flex items-center justify-between">
                    <span>Open Vulnerabilities</span>
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                  </div>
                  <div className="text-2xl font-bold text-white mt-2">{stats.totalVulnerabilities}</div>
                  <div className="text-[11px] text-amber-400 mt-1">{stats.pendingApprovals} awaiting approval</div>
                </div>

                <div className="p-5 rounded-2xl bg-[#0B1120] border border-rose-500/30">
                  <div className="text-xs text-rose-300 flex items-center justify-between">
                    <span>Critical Security Issues</span>
                    <AlertOctagon className="w-4 h-4 text-rose-400" />
                  </div>
                  <div className="text-2xl font-bold text-rose-400 mt-2">{stats.criticalOpen}</div>
                  <div className="text-[11px] text-rose-300/70 mt-1">Immediate action required</div>
                </div>

                <div className="p-5 rounded-2xl bg-[#0B1120] border border-emerald-500/30">
                  <div className="text-xs text-emerald-300 flex items-center justify-between">
                    <span>Remediated Issues</span>
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  </div>
                  <div className="text-2xl font-bold text-emerald-400 mt-2">{stats.remediatedCount}</div>
                  <div className="text-[11px] text-emerald-300/70 mt-1">Rollback snapshots active</div>
                </div>

                <div className="p-5 rounded-2xl bg-gradient-to-br from-cyan-500/15 to-blue-600/10 border border-cyan-500/40">
                  <div className="text-xs text-cyan-300 flex items-center justify-between">
                    <span>Cloud Security Score</span>
                    <Shield className="w-4 h-4 text-cyan-400" />
                  </div>
                  <div className="text-2xl font-extrabold text-white mt-2">
                    {stats.score}<span className="text-sm font-normal text-slate-400">/100</span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800 rounded-full mt-2 overflow-hidden">
                    <div
                      className={`h-full transition-all duration-500 ${
                        stats.score >= 80 ? 'bg-emerald-400' : stats.score >= 55 ? 'bg-amber-400' : 'bg-rose-500'
                      }`}
                      style={{ width: `${stats.score}%` }}
                    />
                  </div>
                </div>
              </div>

              {/* Risk Distribution & Service Health */}
              <div className="grid lg:grid-cols-12 gap-6">
                {/* Severity Breakdown */}
                <div className="lg:col-span-6 p-6 rounded-2xl bg-[#0B1120] border border-slate-800 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-bold text-white">Risk Severity Distribution</h2>
                    <span className="text-xs text-slate-400">Live Posture Telemetry</span>
                  </div>

                  {[
                    { label: 'Critical (CVSS 9.0–10.0)', count: stats.criticalOpen, color: 'bg-rose-500', max: 6 },
                    { label: 'High (CVSS 7.0–8.9)', count: stats.highOpen, color: 'bg-amber-500', max: 6 },
                    { label: 'Medium (CVSS 4.0–6.9)', count: stats.mediumOpen, color: 'bg-sky-500', max: 6 },
                    { label: 'Low (CVSS 0.1–3.9)', count: stats.lowOpen, color: 'bg-emerald-500', max: 6 }
                  ].map((bar, i) => (
                    <div key={i} className="space-y-1.5">
                      <div className="flex justify-between text-xs">
                        <span className="text-slate-300">{bar.label}</span>
                        <span className="font-mono font-semibold text-white">{bar.count} open</span>
                      </div>
                      <div className="h-2.5 rounded-full bg-slate-900 overflow-hidden">
                        <div
                          className={`h-full ${bar.color} rounded-full transition-all duration-500`}
                          style={{ width: `${Math.min(100, (bar.count / bar.max) * 100)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>

                {/* AWS Service Compliance Health */}
                <div className="lg:col-span-6 p-6 rounded-2xl bg-[#0B1120] border border-slate-800 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-bold text-white">AWS Service Posture Breakdown</h2>
                    <span className="text-xs text-cyan-400">CIS AWS Foundations v3.0</span>
                  </div>

                  {[
                    { service: 'Amazon S3', icon: Database, total: 42, open: findings.filter(f => f.service === 'S3' && f.status !== 'Remediated').length },
                    { service: 'AWS IAM', icon: Key, total: 68, open: findings.filter(f => f.service === 'IAM' && f.status !== 'Remediated').length },
                    { service: 'Amazon EC2', icon: Server, total: 38, open: findings.filter(f => f.service === 'EC2' && f.status !== 'Remediated').length }
                  ].map((svc, idx) => {
                    const SvcIcon = svc.icon;
                    const compliancePct = Math.round(((svc.total - svc.open) / svc.total) * 100);
                    return (
                      <div key={idx} className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center">
                            <SvcIcon className="w-4 h-4 text-cyan-400" />
                          </div>
                          <div>
                            <div className="text-sm font-semibold text-white">{svc.service}</div>
                            <div className="text-xs text-slate-400">{svc.total} monitored • {svc.open} open risks</div>
                          </div>
                        </div>
                        <div className="text-right">
                          <div className="text-sm font-bold text-cyan-400">{compliancePct}%</div>
                          <div className="text-[11px] text-slate-500">Compliant</div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Priority Findings Action Table */}
              <div className="rounded-2xl bg-[#0B1120] border border-slate-800 overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h2 className="text-sm font-bold text-white">Priority Vulnerabilities Requiring Attention</h2>
                  <button
                    onClick={() => setActiveTab('findings')}
                    className="text-xs text-cyan-400 hover:underline flex items-center gap-1"
                  >
                    View All Findings <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="divide-y divide-slate-800/80">
                  {findings.slice(0, 4).map(f => (
                    <div key={f.id} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-900/40 transition">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2.5 flex-wrap">
                          <SeverityBadge severity={f.severity} />
                          <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-300">{f.service}</span>
                          <span className="text-sm font-semibold text-white">{f.title}</span>
                        </div>
                        <div className="text-xs font-mono text-slate-400">{f.resourceId}</div>
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0">
                        <StatusBadge status={f.status} />
                        <button
                          onClick={() => {
                            setSelectedFindingId(f.id);
                            setActiveTab('ai-analyzer');
                          }}
                          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
                        >
                          AI Inspect
                        </button>
                        {f.status !== 'Remediated' && (
                          <button
                            onClick={() => handleRemediate(f)}
                            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition"
                          >
                            {f.requiresApproval && f.status !== 'Pending Approval' ? 'Request Fix' : 'Auto-Fix'}
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {/* ================================================================
              TAB 2: AWS SECURITY MONITORING (S3, IAM, EC2 FINDINGS)
             ================================================================ */}
          {activeTab === 'findings' && (
            <div className="space-y-5">
              {/* Filter & Search Bar */}
              <div className="p-4 rounded-2xl bg-[#0B1120] border border-slate-800 flex flex-wrap items-center gap-3">
                <div className="relative flex-1 min-w-[220px]">
                  <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    placeholder="Search ARN, bucket name, security group, or finding ID..."
                    value={searchQuery}
                    onChange={e => setSearchQuery(e.target.value)}
                    className="w-full pl-9 pr-4 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:border-cyan-400 focus:outline-none"
                  />
                </div>

                <select
                  value={serviceFilter}
                  onChange={e => setServiceFilter(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200"
                >
                  <option value="ALL">All AWS Services</option>
                  <option value="S3">Amazon S3</option>
                  <option value="IAM">AWS IAM</option>
                  <option value="EC2">Amazon EC2</option>
                </select>

                <select
                  value={severityFilter}
                  onChange={e => setSeverityFilter(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200"
                >
                  <option value="ALL">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>

                <select
                  value={statusFilter}
                  onChange={e => setStatusFilter(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="Open">Open</option>
                  <option value="Pending Approval">Awaiting Approval</option>
                  <option value="Remediated">Remediated</option>
                </select>
              </div>

              {/* Findings List */}
              <div className="space-y-3">
                {filteredFindings.length === 0 ? (
                  <div className="p-10 rounded-2xl bg-[#0B1120] border border-slate-800 text-center text-slate-400 text-sm">
                    No AWS security findings match your active filters.
                  </div>
                ) : (
                  filteredFindings.map(f => (
                    <div key={f.id} className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800 hover:border-slate-700 transition space-y-3">
                      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2.5 flex-wrap">
                            <span className="text-xs font-mono text-slate-500">{f.id}</span>
                            <SeverityBadge severity={f.severity} />
                            <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                              {f.service} • {f.region}
                            </span>
                            <span className="text-xs font-mono text-slate-400">CVSS {f.cvss}</span>
                          </div>
                          <h3 className="text-base font-bold text-white">{f.title}</h3>
                          <div className="text-xs font-mono text-slate-400 break-all">{f.resourceId}</div>
                        </div>

                        <div className="flex items-center gap-2.5 shrink-0">
                          <StatusBadge status={f.status} />
                          <button
                            onClick={() => {
                              setSelectedFindingId(f.id);
                              setActiveTab('ai-analyzer');
                            }}
                            className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition flex items-center gap-1.5"
                          >
                            <Sparkles className="w-3.5 h-3.5" /> AI Risk Analysis
                          </button>
                          {f.status !== 'Remediated' ? (
                            <button
                              onClick={() => handleRemediate(f)}
                              className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 hover:brightness-110 transition"
                            >
                              {f.requiresApproval && f.status !== 'Pending Approval' ? 'Queue Approval' : 'Execute Fix'}
                            </button>
                          ) : (
                            <button
                              onClick={() => handleRollback(f.id)}
                              className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-rose-500/20 text-slate-300 hover:text-rose-300 border border-slate-700 transition flex items-center gap-1.5"
                            >
                              <RotateCcw className="w-3.5 h-3.5" /> Rollback
                            </button>
                          )}
                        </div>
                      </div>

                      <p className="text-xs text-slate-300 bg-slate-900/70 p-3 rounded-xl border border-slate-800/80">
                        <strong className="text-cyan-400">AI Summary:</strong> {f.aiSummary}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* ================================================================
              TAB 3: AI-POWERED RISK ANALYZER & COPILOT
             ================================================================ */}
          {activeTab === 'ai-analyzer' && (
            <div className="grid lg:grid-cols-12 gap-6">
              {/* Left Selector */}
              <div className="lg:col-span-4 space-y-2.5">
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1">
                  Select Finding to Inspect
                </div>
                {findings.map(f => (
                  <button
                    key={f.id}
                    onClick={() => setSelectedFindingId(f.id)}
                    className={`w-full text-left p-3.5 rounded-xl border transition ${
                      selectedFinding.id === f.id
                        ? 'bg-cyan-500/10 border-cyan-500/50'
                        : 'bg-[#0B1120] border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-mono text-cyan-400">{f.service} • {f.id}</span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <div className="text-xs font-semibold text-white line-clamp-1">{f.title}</div>
                  </button>
                ))}
              </div>

              {/* Right Deep-Dive Analysis */}
              <div className="lg:col-span-8 space-y-5">
                <div className="p-6 rounded-2xl bg-[#0B1120] border border-slate-800 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={selectedFinding.severity} />
                        <span className="text-xs font-mono text-slate-400">CVSS {selectedFinding.cvss}</span>
                        <StatusBadge status={selectedFinding.status} />
                      </div>
                      <h2 className="text-lg font-bold text-white">{selectedFinding.title}</h2>
                      <div className="text-xs font-mono text-cyan-400 mt-0.5">{selectedFinding.resourceId}</div>
                    </div>

                    {selectedFinding.status !== 'Remediated' && (
                      <button
                        onClick={() => handleRemediate(selectedFinding, true)}
                        className="px-4 py-2 rounded-xl text-xs font-semibold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 hover:brightness-110 transition flex items-center gap-1.5"
                      >
                        <ShieldCheck className="w-4 h-4" /> Apply Recommended Fix
                      </button>
                    )}
                  </div>

                  <div className="grid sm:grid-cols-2 gap-4">
                    <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                      <div className="text-xs font-semibold text-rose-400 mb-1">Why This Vulnerability Is Dangerous</div>
                      <p className="text-xs text-slate-300 leading-relaxed">{selectedFinding.aiSummary}</p>
                    </div>
                    <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-800">
                      <div className="text-xs font-semibold text-amber-400 mb-1">Exploit & Attack Vector</div>
                      <p className="text-xs text-slate-300 leading-relaxed">{selectedFinding.attackVector}</p>
                    </div>
                  </div>

                  {/* Before vs After Configuration Diff */}
                  <div className="grid sm:grid-cols-2 gap-4">
                    <div>
                      <div className="text-xs font-mono text-rose-400 mb-1.5">Current Insecure Configuration</div>
                      <pre className="p-3.5 rounded-xl bg-slate-950 border border-rose-500/30 text-[11px] font-mono text-rose-200 overflow-x-auto">
                        {selectedFinding.beforeConfig}
                      </pre>
                    </div>
                    <div>
                      <div className="text-xs font-mono text-emerald-400 mb-1.5">AI-Hardened Target Configuration</div>
                      <pre className="p-3.5 rounded-xl bg-slate-950 border border-emerald-500/30 text-[11px] font-mono text-emerald-200 overflow-x-auto">
                        {selectedFinding.afterConfig}
                      </pre>
                    </div>
                  </div>

                  {/* Boto3 Remediation Script */}
                  <div>
                    <div className="text-xs font-mono text-cyan-400 mb-1.5">Automated Boto3 Remediation Payload</div>
                    <pre className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200 overflow-x-auto">
                      {selectedFinding.boto3Snippet}
                    </pre>
                  </div>
                </div>

                {/* Interactive AI Security Copilot */}
                <div className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800 space-y-3">
                  <div className="flex items-center gap-2 text-sm font-bold text-white">
                    <Sparkles className="w-4 h-4 text-cyan-400" /> Ask Guardian AI Security Copilot
                  </div>
                  <div className="max-h-44 overflow-y-auto space-y-2.5 pr-1">
                    {aiChatHistory.map((msg, i) => (
                      <div
                        key={i}
                        className={`p-3 rounded-xl text-xs whitespace-pre-line leading-relaxed ${
                          msg.role === 'user'
                            ? 'bg-cyan-500/15 border border-cyan-500/30 text-cyan-100 ml-8'
                            : 'bg-slate-900 border border-slate-800 text-slate-300 mr-8'
                        }`}
                      >
                        {msg.text}
                      </div>
                    ))}
                  </div>
                  <form onSubmit={handleAskAiCopilot} className="flex gap-2">
                    <input
                      type="text"
                      placeholder="Ask about blast radius, IAM least-privilege JSON, or CIS compliance..."
                      value={aiPrompt}
                      onChange={e => setAiPrompt(e.target.value)}
                      className="flex-1 px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white focus:border-cyan-400 focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="px-4 py-2 rounded-xl text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition"
                    >
                      Analyze
                    </button>
                  </form>
                </div>
              </div>
            </div>
          )}

          {/* ================================================================
              TAB 4: AUTOMATED REMEDIATION WORKFLOWS & APPROVAL QUEUE
             ================================================================ */}
          {activeTab === 'remediation' && (
            <div className="space-y-6">
              <div className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h2 className="text-base font-bold text-white">Autonomous Self-Healing Guardrails</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Critical IAM and public S3 mutations require dual-control approval unless explicitly overridden. Every execution captures a pre-change configuration snapshot.
                  </p>
                </div>
                <label className="flex items-center gap-2.5 text-xs font-medium text-slate-200 bg-slate-900 px-4 py-2.5 rounded-xl border border-slate-700 cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={autoRemediateLowMed}
                    onChange={e => {
                      setAutoRemediateLowMed(e.target.checked);
                      if (e.target.checked) {
                        findings
                          .filter(f => (f.severity === 'Low' || f.severity === 'Medium') && f.status === 'Open')
                          .forEach(f => handleRemediate(f, true));
                      }
                    }}
                    className="accent-cyan-400"
                  />
                  Auto-Fix Low & Medium Risks
                </label>
              </div>

              <div className="grid md:grid-cols-2 gap-4">
                {findings.map(f => (
                  <div key={f.id} className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800 flex flex-col justify-between gap-4">
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <SeverityBadge severity={f.severity} />
                        <StatusBadge status={f.status} />
                      </div>
                      <h3 className="text-sm font-bold text-white">{f.remediationTitle}</h3>
                      <div className="text-xs font-mono text-slate-400">{f.resourceName}</div>
                      <p className="text-xs text-slate-400">{f.aiSummary}</p>
                    </div>

                    <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2">
                      <span className="text-[11px] text-slate-500">
                        {f.requiresApproval ? 'Approval Gated (High Blast Radius)' : 'Safe Auto-Remediation'}
                      </span>

                      {f.status === 'Open' && (
                        <button
                          onClick={() => handleRemediate(f)}
                          className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition"
                        >
                          {f.requiresApproval ? 'Submit for Approval' : 'Execute Remediation'}
                        </button>
                      )}

                      {f.status === 'Pending Approval' && (
                        <button
                          onClick={() => handleRemediate(f, true)}
                          className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-purple-500 hover:bg-purple-400 text-white transition"
                        >
                          Approve & Execute Now
                        </button>
                      )}

                      {f.status === 'Remediated' && (
                        <button
                          onClick={() => handleRollback(f.id)}
                          className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-rose-500/20 text-slate-300 hover:text-rose-300 border border-slate-700 transition flex items-center gap-1.5"
                        >
                          <RotateCcw className="w-3.5 h-3.5" /> Rollback Snapshot
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ================================================================
              TAB 5: CLOUDTRAIL AUDIT LOGS & DOWNLOADABLE SECURITY REPORTS
             ================================================================ */}
          {activeTab === 'audit' && (
            <div className="space-y-6">
              {/* Report Generator Card */}
              <div className="p-6 rounded-2xl bg-gradient-to-r from-[#0B1120] to-slate-900 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h2 className="text-base font-bold text-white">Executive Compliance & AI Audit Reports</h2>
                  <p className="text-xs text-slate-400 mt-1">
                    Export full vulnerability inventories, CVSS risk classifications, AI remediation explanations, and posture improvement metrics.
                  </p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <button
                    onClick={() => downloadExecutiveReport('md')}
                    className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition flex items-center gap-2"
                  >
                    <Download className="w-4 h-4" /> Download Markdown Report
                  </button>
                  <button
                    onClick={() => downloadExecutiveReport('json')}
                    className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-white border border-slate-700 transition flex items-center gap-2"
                  >
                    <Download className="w-4 h-4 text-cyan-400" /> Export JSON
                  </button>
                </div>
              </div>

              {/* Immutable Activity Log Table */}
              <div className="rounded-2xl bg-[#0B1120] border border-slate-800 overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                  <h3 className="text-sm font-bold text-white">Immutable Security & Remediation Activity Log</h3>
                  <span className="text-xs font-mono text-slate-400">{auditLogs.length} events recorded</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-3 px-4 font-semibold">Event ID</th>
                        <th className="py-3 px-4 font-semibold">Timestamp</th>
                        <th className="py-3 px-4 font-semibold">Actor</th>
                        <th className="py-3 px-4 font-semibold">Action</th>
                        <th className="py-3 px-4 font-semibold">Target Resource</th>
                        <th className="py-3 px-4 font-semibold">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {auditLogs.map(log => (
                        <tr key={log.id} className="hover:bg-slate-900/40">
                          <td className="py-3 px-4 font-mono text-cyan-400">{log.id}</td>
                          <td className="py-3 px-4 font-mono text-slate-400">{log.timestamp}</td>
                          <td className="py-3 px-4 text-slate-200">{log.actor}</td>
                          <td className="py-3 px-4 font-mono text-white">{log.action}</td>
                          <td className="py-3 px-4 font-mono text-slate-400">{log.target}</td>
                          <td className="py-3 px-4">
                            <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 font-medium">
                              {log.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ================================================================
              TAB 6: PRODUCTION PYTHON FASTAPI + AWS STS BACKEND BLUEPRINT
             ================================================================ */}
          {activeTab === 'blueprint' && (
            <div className="space-y-4">
              <div className="p-5 rounded-2xl bg-[#0B1120] border border-slate-800">
                <h2 className="text-base font-bold text-white">Production FastAPI + Boto3 + AWS STS Architecture</h2>
                <p className="text-xs text-slate-400 mt-1">
                  To connect this frontend to a live AWS account safely, deploy the FastAPI backend below using short-lived <strong>AWS STS AssumeRole</strong> credentials with an <code>ExternalId</code>—never store static IAM access keys in frontend code.
                </p>
              </div>
              <pre className="p-5 rounded-2xl bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto leading-relaxed">
                {FASTAPI_BACKEND_CODE}
              </pre>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}