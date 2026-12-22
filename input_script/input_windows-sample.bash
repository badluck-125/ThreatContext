#!/bin/bash
SAMPLE_FILE="./windows_sample-short.json"
METADATA_SAMPLE_FILE="./windows_sample-metadata.json"
TEMP_OUTPUT_FILE="./input_windows-sample_temp.json"
API_ENDPOINT_SAMPLE="http://127.0.0.1:8090/index.php/sample-entry"
#API_ENDPOINT_SAMPLE="http://127.0.0.1:8090"

METADATA_PLATFORM="windows"
METADATA_SOURCE="d4rk-d4nph3/Windows-Event-Samples"

#    id                SERIAL PRIMARY KEY,
#    platform          TEXT  NOT NULL,       -- platform name (string per XML)
#    title             TEXT  NOT NULL,
#    point_of_interest JSONB,                -- JSON column per XML
#    sample_content    TEXT  NOT NULL,       -- raw log sample (largestring)
#    sample_source     TEXT NOT NULL DEFAULT 'unprovided',
#    date_added        DATE  NOT NULL DEFAULT CURRENT_DATE,
#    date_modified    DATE  NOT NULL DEFAULT CURRENT_DATE



while read -r line;
do

    echo $line > $TEMP_OUTPUT_FILE
    targetEventID=$(echo $line | jq '.EventID')

    targetTitle=$(cat  ./windows_sample-metadata.json | jq '.[] | select(.EventID == "'$targetEventID'")' | jq '.Title')
    targetPOI=$(cat  ./windows_sample-metadata.json | jq '.[] | select(.EventID == "'$targetEventID'")' | jq '.Point_of_interest')
    targetContent=$line

    #jq -n --arg arg_platform $METADATA_PLATFORM --arg arg_title $targetTitle --arg arg_poi $targetPOI --arg arg_content $targetContent --arg arg_source $METADATA_SOURCE '{"platform": $arg_platform, "title": $arg_title, "poi": $arg_poi, "sample_content": $arg_content, "sample_source": $arg_source}' > $TEMP_OUTPUT_FILE

    jq -n \
    --arg platform "$METADATA_PLATFORM" \
    --arg source "$METADATA_SOURCE" \
    --slurpfile meta windows_sample-metadata.json \
    --slurpfile sample windows_sample-short.json \
    '($meta[0][] | select(.EventID == "'"$targetEventID"'")) as $m
    | ($sample[]  | select(.EventID == '"$targetEventID"')) as $s
    | { platform:        $platform,
        title:           $m.Title,
        point_of_interest: $m.Point_of_interest,
        sample_content:  $s,
        sample_source:   $source }' > "$TEMP_OUTPUT_FILE"

    curl -X POST $API_ENDPOINT_SAMPLE -H 'Content-Type: application/json' --data @$TEMP_OUTPUT_FILE


done < $SAMPLE_FILE

#echo "Last EventID="$targetEventID
#echo "Last Title="$targetTitle
#echo "Last POI="$targetPOI
#echo "Last content="$targetContent

#cat $TEMP_OUTPUT_FILE | jq

exit 0
