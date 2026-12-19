param namespaceName string

var routes = ['monitor', 'client']
var roles = [
  'd5a91429-5739-47e2-a06b-3470a27159e7' // EventGrid Data Sender
  '78cbd9e7-9798-4e2e-9b5a-547d9ebb31fb' // EventGrid Data Receiver
]

resource ns 'Microsoft.EventGrid/namespaces@2025-02-15' = {
  name: namespaceName
  location: resourceGroup().location
  sku: {
    name: 'Standard'
    capacity: 1
  }
  properties: {
    publicNetworkAccess: 'Enabled'
  }
}

resource topic 'Microsoft.EventGrid/namespaces/topics@2025-02-15' = {
  parent: ns
  name: 'incidents'
  properties: {
    inputSchema: 'CloudEventSchemaV1_0'
    eventRetentionInDays: 1
  }
}

resource queues 'Microsoft.EventGrid/namespaces/topics/eventSubscriptions@2025-02-15' = [for route in routes: {
  parent: topic
  name: route
  properties: {
    deliveryConfiguration: {
      deliveryMode: 'Queue'
      queue: {
        eventTimeToLive: 'P1D'
        maxDeliveryCount: 4
        receiveLockDurationInSeconds: 60
      }
    }
    filtersConfiguration: route == 'monitor' ? {
      includedEventTypes: ['com.example.incident.created']
    } : {
      filters: [
        {
          key: 'source'
          operatorType: 'StringIn'
          values: ['https://mcp.example.com/tenants/acme']
        }
      ]
    }
  }
}]

resource access 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for role in roles: {
  scope: ns
  name: guid(ns.id, deployer().objectId, role)
  properties: {
    principalId: deployer().objectId
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role)
  }
}]

output hostname string = ns.properties.topicsConfiguration.hostname
