export type Language = 'bn' | 'en';

export type AssessmentLabel =
  | 'Strongly Supported'
  | 'Partially Supported'
  | 'Mixed Evidence'
  | 'Not Sufficiently Supported'
  | 'Contradicted by Available Evidence';

export type SourceCategory =
  | 'Government & Official'
  | 'Academic & Scientific'
  | 'International Organization'
  | 'Reputable Journalism'
  | 'Policy & Think Tank'
  | 'Other Web Source';

export interface VerifiedSource {
  id: string; // e.g., "S1"
  originalTitle: string;
  url: string;
  domain: string;
  category: SourceCategory;
  publicationDate: string | null;
  relevantFinding: string;
  authorityAssessment: string;
  methodologyNote: string;
  evidenceRole: 'supporting' | 'contradicting' | 'mixed' | 'context';
}

export interface EvidenceItem {
  id: string;
  claim: string;
  sourceFinding: string;
  interpretation: string;
  sourceIds: string[];
}

export interface EvidenceMapNode {
  id: string;
  type: 'main_claim' | 'supporting' | 'contradicting' | 'research' | 'unresolved';
  label: string;
  summary: string;
  sourceIds: string[];
}

export interface EvidenceMapEdge {
  from: string;
  to: string;
  relation: 'supports' | 'contradicts' | 'qualifies' | 'investigates' | 'gap';
  label: string;
}

export interface InvestigationStepTrace {
  step: number;
  title: string;
  summary: string;
}

export interface InvestigationReport {
  id: string;
  query: string;
  detectedLanguage: Language;
  reportLanguage: Language;
  createdAt: string;
  searchQueriesExecuted: string[];
  questionAnalysis: {
    mainClaim: string;
    context: string;
    subtopics: string[];
  };
  assessment: AssessmentLabel;
  assessmentRationale: string;
  sections: {
    directAnswer: string;
    supportingEvidence: EvidenceItem[];
    contradictingEvidence: EvidenceItem[];
    sourceAnalysis: VerifiedSource[];
    evidenceAssessment: {
      strength: string;
      limitations: string;
      sourceIndependence: string;
      agreementAndDisagreement: string;
      unresolvedQuestions: string[];
    };
    finalAssessment: string;
  };
  evidenceMap: {
    nodes: EvidenceMapNode[];
    edges: EvidenceMapEdge[];
  };
  processTrace: InvestigationStepTrace[];
}

export interface SearchSourceItem {
  id: string;
  originalTitle: string;
  url: string;
  domain: string;
  category: SourceCategory;
  publicationDate: string | null;
  snippet: string;
  relevanceNote: string;
}

export interface WebSearchResponse {
  id: string;
  query: string;
  detectedLanguage: Language;
  responseLanguage: Language;
  createdAt: string;
  searchQueriesExecuted: string[];
  overview: string;
  keyTakeaways: string[];
  sources: SearchSourceItem[];
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  sourceIdsCited?: string[];
  additionalSources?: VerifiedSource[];
  timestamp: string;
}

export interface HistoryEntry {
  id: string;
  type: 'investigation' | 'search';
  query: string;
  language: Language;
  createdAt: string;
  assessment?: AssessmentLabel;
  sourceCount: number;
  report?: InvestigationReport;
  searchResult?: WebSearchResponse;
}

export interface HealthStatus {
  ok: boolean;
  searchConfigured: boolean;
  provider: string;
  model: string;
}
