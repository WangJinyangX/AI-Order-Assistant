# Fixed diagnostics are observations, not a Maven root-cause assertion.
# Stdout is still only the exact pre-existing Maven realm coordinate stream.
BEGIN {
    arun = ENVIRON["GITHUB_RUN_ID"]
    aattempt = ENVIRON["GITHUB_RUN_ATTEMPT"]
    asource = ENVIRON["GITHUB_SHA"]
    adiagnostic = (public_diagnostic == 1 && ENVIRON["GITHUB_ACTIONS"] == "true" && ENVIRON["RUNNER_ENVIRONMENT"] == "github-hosted" && ENVIRON["RUNNER_OS"] == "Linux" && ENVIRON["GITHUB_REPOSITORY"] == "WangJinyangX/AI-Order-Assistant" && ENVIRON["GITHUB_JOB"] == "verify" && arun ~ /^[1-9][0-9]*$/ && length(arun) <= 16 && aattempt ~ /^[1-9][0-9]*$/ && length(aattempt) <= 4 && asource ~ /^[0-9a-f]+$/ && length(asource) == 40)
}

adiagnostic && (/^\[ERROR\]([[:space:]]|$)/ || /^[[:space:]]*Caused by: (org\.apache\.maven\.|org\.eclipse\.aether\.)/) {
    aobserved++
    if ($0 ~ /DependencyResolutionException|ArtifactResolutionException|ArtifactNotFoundException|ArtifactTransferException|Could not resolve dependencies for project|Could not find artifact|Could not transfer artifact/) adependency++
    else if ($0 ~ /CompilationFailureException|\[ERROR\][[:space:]]+COMPILATION ERROR|maven-compiler-plugin:[A-Za-z0-9_.+-]+:(compile|testCompile)([[:space:]]|$)|Compilation failure/) acompile++
    else if ($0 ~ /maven-(surefire|failsafe)-plugin:[A-Za-z0-9_.+-]+:(test|integration-test|verify)([[:space:]]|$)|There are test failures\.|SurefireBooterForkException/) atest++
    else if ($0 ~ /PluginResolutionException|PluginNotFoundException|NoPluginFoundForPrefixException|MojoNotFoundException|PluginDescriptorParsingException|PluginExecutionException|PluginConfigurationException|Plugin [A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+ or one of its dependencies could not be resolved/) aplugin++
    else if ($0 ~ /Non-resolvable (parent|import) POM|Non-readable POM|Non-parseable POM|Malformed POM|ProjectBuildingException|ModelBuildingException|NoGoalSpecifiedException|MissingProjectException|MavenExecutionException/) aconfig++
    else aunknown++
}

# Stream Maven's debug output into a strictly coordinate-only role list; no raw logs retained.
/^\[DEBUG\] Populating class realm / {
    role = $NF
    if (role !~ /^plugin>[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+$/) role = ""
    next
}
/^\[DEBUG\]   Included: / && role != "" {
    if (NF != 3 || $NF !~ /^[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+(:[A-Za-z0-9_.+-]+)?$/) { arealm_bad = 1; exit 2 }
    print role "|" $NF
}

END {
    if (adiagnostic && aobserved <= 2147483647) {
        printf "{\"schema\":\"a1-public-ci-diagnostic-v1\",\"kind\":\"maven-error-categories\",\"identity\":{\"run\":%s,\"attempt\":%s,\"source\":\"%s\"},\"observedErrorLines\":%.0f,\"categories\":{\"dependency-resolution\":%.0f,\"compile\":%.0f,\"test\":%.0f,\"plugin\":%.0f,\"config\":%.0f,\"unknown\":%.0f},\"realmFilterRejected\":%s,\"observationOnly\":true}\n", arun, aattempt, asource, aobserved, adependency, acompile, atest, aplugin, aconfig, aunknown, (arealm_bad ? "true" : "false") > "/dev/stderr"
    } else if (adiagnostic) {
        print "{\"schema\":\"a1-public-ci-diagnostic-v1\",\"kind\":\"maven-error-categories\",\"projectionUnavailable\":true}" > "/dev/stderr"
    }
}
