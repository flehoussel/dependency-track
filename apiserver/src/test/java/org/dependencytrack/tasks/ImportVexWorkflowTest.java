/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.tasks;

import io.github.resilience4j.core.IntervalFunction;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.common.datasource.DataSourceRegistry;
import org.dependencytrack.dex.activity.DeleteFilesActivity;
import org.dependencytrack.dex.engine.api.DexEngine;
import org.dependencytrack.dex.engine.api.TaskType;
import org.dependencytrack.dex.engine.api.TaskWorkerOptions;
import org.dependencytrack.dex.engine.api.WorkflowRunStatus;
import org.dependencytrack.dex.engine.api.request.CreateTaskQueueRequest;
import org.dependencytrack.dex.engine.api.request.CreateWorkflowRunRequest;
import org.dependencytrack.dex.testing.WorkflowTestExtension;
import org.dependencytrack.filestorage.api.FileStorage;
import org.dependencytrack.filestorage.memory.MemoryFileStorage;
import org.dependencytrack.filestorage.proto.v1.FileMetadata;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao;
import org.dependencytrack.persistence.jdbi.FindingAnalysisDao.AnalysisTrail;
import org.dependencytrack.proto.internal.workflow.v1.DeleteFilesArgument;
import org.dependencytrack.proto.internal.workflow.v1.ImportVexArg;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import static org.apache.commons.io.IOUtils.resourceToURL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.dependencytrack.dex.DexWorkflowLabels.WF_LABEL_PROJECT_UUID;
import static org.dependencytrack.dex.DexWorkflowLabels.WF_LABEL_VEX_UPLOAD_TOKEN;
import static org.dependencytrack.dex.api.payload.PayloadConverters.protoConverter;
import static org.dependencytrack.dex.api.payload.PayloadConverters.voidConverter;
import static org.dependencytrack.notification.NotificationTestUtil.createCatchAllNotificationRule;
import static org.dependencytrack.notification.NotificationTestUtil.getNotificationOutbox;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_VEX_CONSUMED;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_VEX_PROCESSED;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class ImportVexWorkflowTest extends PersistenceCapableTest {

    @RegisterExtension
    private final WorkflowTestExtension workflowTest =
            new WorkflowTestExtension(DataSourceRegistry.getInstance().getDefault());

    private FileStorage fileStorage;

    @BeforeEach
    void beforeEach() {
        fileStorage = new MemoryFileStorage();

        final DexEngine engine = workflowTest.getEngine();

        engine.registerWorkflow(
                new ImportVexWorkflow(), protoConverter(ImportVexArg.class), voidConverter(), Duration.ofSeconds(5));
        engine.registerActivity(
                new ImportVexActivity(fileStorage), protoConverter(ImportVexArg.class), voidConverter());
        engine.registerActivity(
                new DeleteFilesActivity(fileStorage), protoConverter(DeleteFilesArgument.class), voidConverter());

        engine.createTaskQueue(new CreateTaskQueueRequest(TaskType.WORKFLOW, "default", 1));
        engine.createTaskQueue(new CreateTaskQueueRequest(TaskType.ACTIVITY, "default", 1));
        engine.createTaskQueue(new CreateTaskQueueRequest(TaskType.ACTIVITY, "artifact-imports", 1));

        engine.registerTaskWorker(new TaskWorkerOptions(TaskType.WORKFLOW, "workflow-worker", "default", 1)
                .withMinPollInterval(Duration.ofMillis(25))
                .withPollBackoffFunction(IntervalFunction.of(25)));
        engine.registerTaskWorker(new TaskWorkerOptions(TaskType.ACTIVITY, "activity-worker-default", "default", 1)
                .withMinPollInterval(Duration.ofMillis(25))
                .withPollBackoffFunction(IntervalFunction.of(25)));
        engine.registerTaskWorker(
                new TaskWorkerOptions(TaskType.ACTIVITY, "activity-worker-artifact-imports", "artifact-imports", 1)
                        .withMinPollInterval(Duration.ofMillis(25))
                        .withPollBackoffFunction(IntervalFunction.of(25)));

        engine.start();

        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
    }

    @Test
    void shouldProcessVexSuccessfully() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var vexFileMetadata = storeVexFile("vex-issue2549.json");

        final var runId = startWorkflow(project, vexFileMetadata);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.COMPLETED);

        assertThat(getNotificationOutbox())
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_VEX_CONSUMED))
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_VEX_PROCESSED));

        assertThatThrownBy(() -> fileStorage.get(vexFileMetadata)).isInstanceOf(NoSuchFileException.class);
    }

    @Test
    void shouldApplyVexStatementsOfSpdxDocument() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var component = new Component();
        component.setProject(project);
        component.setName("busybox");
        component.setVersion("1.36.1");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-2099-0001");
        vuln.setSource(Vulnerability.Source.NVD);
        vuln.setSeverity(Severity.HIGH);
        qm.persist(vuln);
        qm.addVulnerability(vuln, component, "none");

        final var vexFileMetadata = fileStorage.store(
                "test/%s-%s".formatted(ImportVexWorkflowTest.class.getSimpleName(), UUID.randomUUID()),
                new ByteArrayInputStream(/* language=JSON */ """
                        {
                          "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                          "@graph": [
                            {
                              "type": "software_Package",
                              "spdxId": "https://example.com/recipe/busybox",
                              "name": "busybox",
                              "software_packageVersion": "1.36.1"
                            },
                            {
                              "type": "security_Vulnerability",
                              "spdxId": "https://example.com/vulnerability/CVE-2099-0001",
                              "externalIdentifier": [
                                {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2099-0001"}
                              ]
                            },
                            {
                              "type": "security_VexNotAffectedVulnAssessmentRelationship",
                              "spdxId": "https://example.com/vex/not-affected",
                              "relationshipType": "doesNotAffect",
                              "from": "https://example.com/vulnerability/CVE-2099-0001",
                              "to": ["https://example.com/recipe/busybox"],
                              "security_justificationType": "vulnerableCodeNotPresent",
                              "security_impactStatement": "Ubuntu specific code"
                            }
                          ]
                        }
                        """.getBytes(StandardCharsets.UTF_8)));

        final var runId = startWorkflow(project, vexFileMetadata);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.COMPLETED);

        final AnalysisTrail analysis = withJdbiHandle(
                handle -> handle.attach(FindingAnalysisDao.class).getTrail(component.getId(), vuln.getId()));
        assertThat(analysis)
                .extracting(
                        AnalysisTrail::state,
                        AnalysisTrail::justification,
                        AnalysisTrail::details,
                        AnalysisTrail::suppressed)
                .containsExactly(
                        AnalysisState.NOT_AFFECTED,
                        AnalysisJustification.CODE_NOT_PRESENT,
                        "Ubuntu specific code",
                        true);

        assertThat(getNotificationOutbox())
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_VEX_CONSUMED))
                .anySatisfy(notification -> assertThat(notification.getGroup()).isEqualTo(GROUP_VEX_PROCESSED));
    }

    @Test
    void shouldFailWhenVexCannotBeParsed() throws Exception {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        final var vexFileMetadata = fileStorage.store(
                "test/%s-%s".formatted(ImportVexWorkflowTest.class.getSimpleName(), UUID.randomUUID()),
                new ByteArrayInputStream(
                        "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.4\",\"unterminated".getBytes()));

        final var runId = startWorkflow(project, vexFileMetadata);
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.FAILED);

        assertThat(getNotificationOutbox()).isEmpty();
        assertThatThrownBy(() -> fileStorage.get(vexFileMetadata)).isInstanceOf(NoSuchFileException.class);
    }

    @Test
    void shouldFailWhenProjectDoesNotExist() throws Exception {
        final var vexFileMetadata = storeVexFile("vex-issue2549.json");
        final var unknownProjectUuid = UUID.randomUUID();
        final var vexUploadToken = UUID.randomUUID();

        final var runId = workflowTest
                .getEngine()
                .createRun(new CreateWorkflowRunRequest<>(ImportVexWorkflow.class)
                        .withLabels(Map.ofEntries(
                                Map.entry(WF_LABEL_VEX_UPLOAD_TOKEN, vexUploadToken.toString()),
                                Map.entry(WF_LABEL_PROJECT_UUID, unknownProjectUuid.toString())))
                        .withArgument(ImportVexArg.newBuilder()
                                .setProjectUuid(unknownProjectUuid.toString())
                                .setProjectName("Acme Example")
                                .setProjectVersion("1.0")
                                .setVexUploadToken(vexUploadToken.toString())
                                .setVexFileMetadata(vexFileMetadata)
                                .build()));
        workflowTest.awaitRunStatus(runId, WorkflowRunStatus.FAILED);

        assertThat(getNotificationOutbox()).isEmpty();
        assertThatThrownBy(() -> fileStorage.get(vexFileMetadata)).isInstanceOf(NoSuchFileException.class);
    }

    private UUID startWorkflow(Project project, FileMetadata vexFileMetadata) {
        return workflowTest
                .getEngine()
                .createRun(new CreateWorkflowRunRequest<>(ImportVexWorkflow.class)
                        .withArgument(ImportVexArg.newBuilder()
                                .setProjectUuid(project.getUuid().toString())
                                .setProjectName(project.getName())
                                .setProjectVersion(project.getVersion() != null ? project.getVersion() : "")
                                .setVexUploadToken(UUID.randomUUID().toString())
                                .setVexFileMetadata(vexFileMetadata)
                                .build()));
    }

    private FileMetadata storeVexFile(String testFileName) throws Exception {
        final var vexFilePath = Paths.get(resourceToURL("/unit/" + testFileName).toURI());

        try (final var fileInputStream = Files.newInputStream(vexFilePath)) {
            return fileStorage.store(
                    "test/%s-%s".formatted(ImportVexWorkflowTest.class.getSimpleName(), UUID.randomUUID()),
                    fileInputStream);
        }
    }
}
