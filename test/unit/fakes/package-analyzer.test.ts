import { describePackageAnalyzerContract } from '#test/contracts/package-analyzer.contract.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';

describePackageAnalyzerContract('InProcessAnalyzer', () => new InProcessAnalyzer());
